#Requires -Version 5.1
<#
.SYNOPSIS
  Checks the promise "no traces in the user profile": starts the published package
  from an unrelated folder and lists all files that are new or changed afterwards in typical
  profile locations, as well as new or changed registry entries (HKCU) that refer to
  ITDoku or the start folder.
.NOTES
  Other programs write to %TEMP% too; therefore only entries whose path looks like .NET,
  PowerShell or ITDoku are reported. Counter-check: -SelfTest creates a matching file
  itself, which must be found.

  Registry: before and after the start, all of HKCU is searched (keys, value names, text values and
  binary values as UTF-16 and ASCII, value names additionally ROT13 as in UserAssist) for "itdoku" and
  the start folder; what is new or different afterwards is reported. Entries from earlier starts
  therefore do not count. Counter-check: -SelfTestRegistry creates a matching value under HKCU\Software,
  which must be found, and deletes it again. The one exception: Windows notes the display name and company
  of ITDoku.exe under Shell\MuiCache when it shows the window. These two values are listed but do not count
  (see docs/data-sheet.md); -SelfTestRegistry also checks that a neighbouring value there does count. Not checked: HKLM (e.g. BAM, which Windows itself keeps per
  started program; not readable without admin rights) and Prefetch.

  Do not start from a running PowerShell 7 (pwsh), but from cmd, Git Bash or Windows PowerShell:
  pwsh itself writes %LOCALAPPDATA%\Microsoft\PowerShell\StartupProfileData-*, which would show up as a finding.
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

# Searches HKCU quickly (in PowerShell itself this took minutes). Compiled before the measurement starts.
Add-Type -Path (Join-Path $PSScriptRoot 'RegistryTraces.cs')

$runDir = Join-Path ([IO.Path]::GetTempPath()) ("itdoku-trace-" + [guid]::NewGuid().ToString('N'))
Copy-Item $Package $runDir -Recurse
# "itdoku" covers program and start folder names; the full path in addition for entries with a short name.
$needles = @('itdoku', $runDir.TrimEnd('\'))
$regBefore = [RegistryTraces]::Find($needles)
$selfKey = 'HKCU:\Software\ITDoku-SelfTest-' + [guid]::NewGuid().ToString('N')
$muiCache = $([RegistryTraces]::MuiCache).Replace('HKCU\', 'HKCU:\')
$selfNote = (Join-Path $runDir 'ITDoku.exe') + '.FriendlyAppName'
$selfNeighbour = (Join-Path $runDir 'itdoku-cli.exe') + '.FriendlyAppName'
$start = Get-Date
try {
    if ($SelfTest -or $SelfTestRegistry) {
        if ($SelfTest) {
            New-Item -ItemType File -Path (Join-Path $env:TEMP "itdoku-selftest-$([guid]::NewGuid().ToString('N')).txt") | Out-Null
        }
        if ($SelfTestRegistry) {
            # Like a real trace: a value with the start folder (the key is deleted again below).
            New-Item -Path $selfKey | Out-Null
            New-ItemProperty -Path $selfKey -Name 'Path' -Value (Join-Path $runDir 'ITDoku.exe') | Out-Null
            # The note of Windows, and one that only looks like it.
            foreach ($name in $selfNote, $selfNeighbour) { New-ItemProperty -Path $muiCache -Name $name -Value 'ITDoku' | Out-Null }
        }
    } else {
        & (Join-Path $runDir 'itdoku-cli.exe') preflight (Join-Path $runDir 'Output') | Out-Host
        # Run comparison: writes Word and HTML (OpenXML) and rewrites the main document; two empty run folders in the package folder are enough.
        $cmp = Join-Path $runDir 'Output\ZZZQA Trace test'
        foreach ($r in @(@('2026-01-01_090000', '2026-01-01T09:00:00+01:00'), @('2026-01-08_090000', '2026-01-08T09:00:00+01:00'))) {
            New-Item -ItemType Directory -Path (Join-Path $cmp $r[0]) -Force | Out-Null
            Set-Content -Path (Join-Path $cmp "$($r[0])\run.json") -Encoding ASCII -Value ('{ "Customer": "ZZZQA Trace test", "Started": "' + $r[1] + '" }')
        }
        & (Join-Path $runDir 'itdoku-cli.exe') compare --run (Join-Path $cmp '2026-01-08_090000') --old (Join-Path $cmp '2026-01-01_090000') | Out-Host
        if ($LASTEXITCODE -ne 0) { "Comparison ended with exit $LASTEXITCODE"; exit 1 }
        # Report and list must be in the newer run folder (and only there: the trace search below checks the rest).
        $newer = Join-Path $cmp '2026-01-08_090000'
        foreach ($f in @('Changes_*.docx', 'Changes_*.html', 'comparisons.json')) {
            if (-not (Get-ChildItem $newer -Filter $f)) { "Comparison: $f is missing in the run folder"; exit 1 }
        }
        if (Get-ChildItem (Join-Path $cmp '2026-01-01_090000') -Filter 'Changes_*') { "Comparison wrote into the earlier run"; exit 1 }
        # UI: WPF loads its own components (fonts, themes); the window closes itself after loading.
        $gui = Start-Process (Join-Path $runDir 'ITDoku.exe') -ArgumentList '--smoke-exit' -WorkingDirectory $runDir -PassThru
        if (-not $gui.WaitForExit(60000)) { taskkill /PID $gui.Id /T /F | Out-Null; "UI did not exit after 60 s"; exit 1 }
        if ($gui.ExitCode -ne 0) { "UI ended with exit $($gui.ExitCode)"; exit 1 }
        "UI started and closed."
    }
    # Windows PowerShell 5.1, in which this script runs, writes its own startup data with a delay (also during the
    # measurement). ITDoku never starts powershell.exe and hosts PowerShell 7, whose files are under Microsoft\PowerShell.
    $ownHostFile = if ($PSVersionTable.PSEdition -eq 'Desktop') { Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive' }
    $hits = foreach ($dir in $watch) {
        if (-not (Test-Path $dir)) { continue }
        Get-ChildItem $dir -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $start -and -not $_.FullName.StartsWith($runDir) -and $_.FullName -match $pattern -and $_.FullName -ne $ownHostFile }
    }
    $regAfter = [RegistryTraces]::Find($needles)
    $regNew = @($regAfter.Keys | Where-Object { -not $regBefore.ContainsKey($_) })
    $exe = Join-Path $runDir 'ITDoku.exe'
    $regNotes = @($regNew | Where-Object { [RegistryTraces]::IsWindowsNote($_, $exe) } | ForEach-Object { $regAfter[$_] })
    $regHits = @($regNew | Where-Object { -not [RegistryTraces]::IsWindowsNote($_, $exe) } | ForEach-Object { $regAfter[$_] })
    if ($SelfTestRegistry) {
        # Exit 2: the check itself is wrong. Expected: one note, and the own key and the neighbour as traces.
        $neighbourFound = @($regHits | Where-Object { $_.Contains($selfNeighbour) }).Count -eq 1
        $keyFound = @($regHits | Where-Object { $_.Contains($selfKey.Replace('HKCU:', 'HKCU')) }).Count -ge 1
        if ($regNotes.Count -ne 1 -or -not $neighbourFound -or -not $keyFound) { "SELF-TEST WRONG: notes $($regNotes.Count), neighbour $neighbourFound, key $keyFound"; exit 2 }
    }
    $found = $false
    if ($hits) {
        "TRACES FOUND (files):"
        $hits | ForEach-Object { "  $($_.FullName)" }
        $found = $true
    } else {
        "No traces found in the profile locations."
    }
    if ($regHits.Count -gt 0) {
        "TRACES FOUND (registry):"
        $regHits | Sort-Object | ForEach-Object { "  $_" }
        $found = $true
    } else {
        "No traces found in the registry (HKCU)."
    }
    if ($regNotes.Count -gt 0) {
        "Noted by Windows itself (does not count):"
        $regNotes | Sort-Object | ForEach-Object { "  $_" }
    }
    if ($found) { exit 1 }
} finally {
    Remove-Item $runDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($SelfTest) { Get-ChildItem $env:TEMP -Filter 'itdoku-selftest-*.txt' | Remove-Item -Force }
    # The notes about this run only (its folder has a unique name).
    (Get-Item $muiCache).GetValueNames() | Where-Object { $_.StartsWith($runDir + '\') } | ForEach-Object { Remove-ItemProperty -Path $muiCache -Name $_ }
    if (Test-Path $selfKey) { Remove-Item $selfKey -Recurse -Force }
}
