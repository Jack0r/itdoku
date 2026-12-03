#Requires -Version 5.1
<#
.SYNOPSIS
  Prüft die Zusage "keine Spuren im Benutzerprofil": Startet das veröffentlichte Paket
  aus einem fremden Ordner und listet alle Dateien, die danach in typischen Profilorten
  neu oder geändert sind, sowie neue oder geänderte Registry-Einträge (HKCU), die auf
  ITDoku oder den Startordner verweisen.
.NOTES
  %TEMP% wird auch von anderen Programmen beschrieben; gemeldet werden deshalb nur Einträge,
  deren Pfad nach .NET, PowerShell oder ITDoku aussieht. Gegenprobe: -SelfTest legt selbst
  eine passende Datei an, die gefunden werden muss.

  Registry: Vor und nach dem Start wird ganz HKCU durchsucht (Schlüssel, Wertnamen, Textwerte und
  Binärwerte als UTF-16 und ASCII, Wertnamen zusätzlich ROT13 wie bei UserAssist) nach "itdoku" und
  dem Startordner; gemeldet wird, was danach neu oder anders ist. Einträge aus früheren Starts zählen
  so nicht. Gegenprobe: -SelfTestRegistry legt einen passenden Wert unter HKCU\Software an, der
  gefunden werden muss, und löscht ihn wieder. Nicht geprüft: HKLM (z. B. BAM, das Windows selbst je
  gestartetem Programm führt; ohne Adminrechte nicht lesbar) und Prefetch.

  Nicht aus einer laufenden PowerShell 7 (pwsh) starten, sondern aus cmd, Git Bash oder Windows PowerShell:
  pwsh schreibt selbst %LOCALAPPDATA%\Microsoft\PowerShell\StartupProfileData-*, das erschiene als Fund.
#>
param(
    [string]$Package = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [switch]$SelfTest,
    [switch]$SelfTestRegistry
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

# Durchsucht HKCU schnell (in PowerShell selbst dauerte das Minuten). Übersetzt wird vor dem Start der Messung.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32;

public static class RegistryTraces
{
    // Schluessel "Pfad|Wertname|Daten" -> gekuerzte Anzeige, fuer alle Eintraege, die einen der Begriffe enthalten.
    public static Dictionary<string, string> Find(string[] needles)
    {
        var hits = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using (var root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default))
            Walk(root, "HKCU", needles, hits, 0);
        return hits;
    }

    static bool Match(string s, string[] needles)
    {
        if (string.IsNullOrEmpty(s)) return false;
        foreach (var n in needles) if (s.IndexOf(n, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        return false;
    }

    static string Rot13(string s)
    {
        var c = s.ToCharArray();
        for (var i = 0; i < c.Length; i++)
        {
            if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + 13) % 26);
            else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + 13) % 26);
        }
        return new string(c);
    }

    static string Text(object v)
    {
        if (v is string) return (string)v;
        if (v is string[]) return string.Join("\n", (string[])v);
        var b = v as byte[];
        if (b == null) return null;
        // Pfade stehen in Binaerwerten (ShellBags, MRU-Listen) als UTF-16, auch ab ungerader Stelle, oder als ASCII.
        var odd = b.Length > 1 ? Encoding.Unicode.GetString(b, 1, b.Length - 1) : "";
        return Encoding.Unicode.GetString(b) + "\n" + odd + "\n" + Encoding.ASCII.GetString(b);
    }

    static void Walk(RegistryKey key, string path, string[] needles, Dictionary<string, string> hits, int depth)
    {
        if (depth > 64) return;
        if (Match(path, needles)) hits[path + "|<Schluessel>"] = path;
        string[] names;
        try { names = key.GetValueNames(); } catch { names = new string[0]; }
        foreach (var name in names)
        {
            object v;
            try { v = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames); } catch { continue; }
            var data = Text(v);
            if (Match(path, needles) || Match(name, needles) || Match(Rot13(name), needles) || Match(data, needles))
            {
                var shown = (data ?? "").Replace("\0", "");
                if (shown.Length > 160) shown = shown.Substring(0, 160) + "...";
                hits[path + "|" + name + "|" + (data ?? "")] = path + " | " + name + " = " + shown;
            }
        }
        string[] subs;
        try { subs = key.GetSubKeyNames(); } catch { return; }
        foreach (var sub in subs)
        {
            RegistryKey child;
            try { child = key.OpenSubKey(sub, false); } catch { continue; }
            if (child == null) continue;
            using (child) Walk(child, path + "\\" + sub, needles, hits, depth + 1);
        }
    }
}
'@

$runDir = Join-Path ([IO.Path]::GetTempPath()) ("itdoku-trace-" + [guid]::NewGuid().ToString('N'))
Copy-Item $Package $runDir -Recurse
# "itdoku" deckt Programm- und Startordnernamen ab; der volle Pfad zusätzlich für Einträge mit kurzem Namen.
$needles = @('itdoku', $runDir.TrimEnd('\'))
$regBefore = [RegistryTraces]::Find($needles)
$selfKey = 'HKCU:\Software\ITDoku-SelfTest-' + [guid]::NewGuid().ToString('N')
$start = Get-Date
try {
    if ($SelfTest -or $SelfTestRegistry) {
        if ($SelfTest) {
            New-Item -ItemType File -Path (Join-Path $env:TEMP "itdoku-selftest-$([guid]::NewGuid().ToString('N')).txt") | Out-Null
        }
        if ($SelfTestRegistry) {
            # Wie eine echte Spur: ein Wert mit dem Startordner (Schlüssel wird unten wieder gelöscht).
            New-Item -Path $selfKey | Out-Null
            New-ItemProperty -Path $selfKey -Name 'Pfad' -Value (Join-Path $runDir 'ITDoku.exe') | Out-Null
        }
    } else {
        & (Join-Path $runDir 'itdoku-cli.exe') preflight (Join-Path $runDir 'Ausgabe') | Out-Host
        # Laufvergleich: schreibt Word und HTML (OpenXML) und das Hauptdokument neu; zwei leere Laufordner im Paketordner genuegen.
        $cmp = Join-Path $runDir 'Ausgabe\ZZZQA Spurentest'
        foreach ($r in @(@('2026-01-01_090000', '2026-01-01T09:00:00+01:00'), @('2026-01-08_090000', '2026-01-08T09:00:00+01:00'))) {
            New-Item -ItemType Directory -Path (Join-Path $cmp $r[0]) -Force | Out-Null
            Set-Content -Path (Join-Path $cmp "$($r[0])\run.json") -Encoding ASCII -Value ('{ "Customer": "ZZZQA Spurentest", "Started": "' + $r[1] + '" }')
        }
        & (Join-Path $runDir 'itdoku-cli.exe') compare --run (Join-Path $cmp '2026-01-08_090000') --old (Join-Path $cmp '2026-01-01_090000') | Out-Host
        if ($LASTEXITCODE -ne 0) { "Vergleich endete mit Exit $LASTEXITCODE"; exit 1 }
        # Bericht und Liste muessen im neueren Laufordner liegen (und nur dort: die Spurensuche unten prueft den Rest).
        $newer = Join-Path $cmp '2026-01-08_090000'
        foreach ($f in @('Aenderungen_*.docx', 'Aenderungen_*.html', 'vergleiche.json')) {
            if (-not (Get-ChildItem $newer -Filter $f)) { "Vergleich: $f fehlt im Laufordner"; exit 1 }
        }
        if (Get-ChildItem (Join-Path $cmp '2026-01-01_090000') -Filter 'Aenderungen_*') { "Vergleich schrieb in den frueheren Lauf"; exit 1 }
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
    $regAfter = [RegistryTraces]::Find($needles)
    $regHits = @($regAfter.Keys | Where-Object { -not $regBefore.ContainsKey($_) } | ForEach-Object { $regAfter[$_] })
    $found = $false
    if ($hits) {
        "SPUREN GEFUNDEN (Dateien):"
        $hits | ForEach-Object { "  $($_.FullName)" }
        $found = $true
    } else {
        "Keine Spuren in den Profilorten gefunden."
    }
    if ($regHits.Count -gt 0) {
        "SPUREN GEFUNDEN (Registry):"
        $regHits | Sort-Object | ForEach-Object { "  $_" }
        $found = $true
    } else {
        "Keine Spuren in der Registry (HKCU) gefunden."
    }
    if ($found) { exit 1 }
} finally {
    Remove-Item $runDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($SelfTest) { Get-ChildItem $env:TEMP -Filter 'itdoku-selftest-*.txt' | Remove-Item -Force }
    if (Test-Path $selfKey) { Remove-Item $selfKey -Recurse -Force }
}
