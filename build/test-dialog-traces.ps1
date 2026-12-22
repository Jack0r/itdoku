#Requires -Version 5.1
<#
.SYNOPSIS
  Measures what the file picker of the UI (choose logo) leaves behind in the user profile: registry (HKCU, e.g.
  ComDlg32 histories and ShellBags) as well as files under "Recent" and in the thumbnail cache of Explorer.
.DESCRIPTION
  Needs real interaction: the script copies the package into a throwaway folder, puts a test logo there in a folder with a
  unique name, starts ITDoku and waits until it has exited. In between, the operator chooses this logo once
  (instructions appear). Before and after, HKCU is searched for "itdoku", the throwaway folder and the folder name of the
  logo (like build/test-traces.ps1); what is new is reported. Exit 1 if traces were found.

  Counter-check: -SelfTest does not start ITDoku but creates a value with the folder name of the logo under HKCU\Software
  itself (like a trace); it must be found (exit 1) and is deleted afterwards.

  Do not start from a running PowerShell 7 (pwsh) (see test-traces.ps1). Only on the development machine, never at a customer's.
#>
param(
    [string]$Package = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'RegistryTraces.cs')

# Without "itdoku" in the name: this way the counter-check really tests the search for folder and logo folder, not just "itdoku".
$runDir = Join-Path ([IO.Path]::GetTempPath()) ("zzzqa-dialog-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir | Out-Null
# Long path: GetTempPath() can return short (8.3) names, the dialog stores the long one.
$runDir = (Get-Item $runDir).FullName
Copy-Item (Join-Path $Package '*') $runDir -Recurse -Exclude 'Output'
$marker = 'ZZZQALogoFolder' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$logoDir = Join-Path $runDir $marker
New-Item -ItemType Directory -Path $logoDir | Out-Null
$logo = Join-Path $logoDir 'zzzqa-logo.png'
# 1 x 1 pixel, complete PNG.
[IO.File]::WriteAllBytes($logo, [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))
$output = Join-Path $runDir 'ZZZQA-Output'
New-Item -ItemType Directory -Path $output | Out-Null

# "itdoku" for program names (e.g. LastVisitedPidlMRU), the folder name for folder histories and ShellBags.
$needles = @('itdoku', $runDir.TrimEnd('\'), $marker)
$fileWatch = @(
    (Join-Path $env:APPDATA 'Microsoft\Windows\Recent'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Explorer')
)
"Searching HKCU (before) ..."
$regBefore = [RegistryTraces]::Find($needles)
$selfKey = 'HKCU:\Software\ZZZQA-DialogSelfTest-' + [guid]::NewGuid().ToString('N')
$start = Get-Date
try {
    if ($SelfTest) {
        New-Item -Path $selfKey | Out-Null
        # Only the folder name of the logo, as in a ShellBag entry (without "itdoku" and without the package folder).
        New-ItemProperty -Path $selfKey -Name 'Folder' -Value $marker | Out-Null
    } else {
        ""
        "ITDoku is starting now. Please:"
        "  1. In the Project step, enter this as the output folder:  $output"
        "  2. 'Company template ...' -> 'Choose logo ...' -> choose this file:  $logo"
        "  3. Click 'Cancel' in the window and close ITDoku (save nothing)."
        "The script waits until ITDoku has exited (15 minutes at most)."
        $gui = Start-Process (Join-Path $runDir 'ITDoku.exe') -WorkingDirectory $runDir -PassThru
        if (-not $gui.WaitForExit(15 * 60 * 1000)) { taskkill /PID $gui.Id /T /F | Out-Null; "ITDoku did not exit within 15 minutes: aborted."; exit 2 }
    }
    "Searching HKCU (after) ..."
    $regAfter = [RegistryTraces]::Find($needles)
    $regHits = @($regAfter.Keys | Where-Object { -not $regBefore.ContainsKey($_) } | ForEach-Object { $regAfter[$_] })
    # Windows writes to these folders during other activity too: list everything changed, marked by the logo name.
    $fileHits = foreach ($dir in $fileWatch) {
        if (-not (Test-Path $dir)) { continue }
        Get-ChildItem $dir -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $start }
    }
    $found = $false
    if ($regHits.Count -gt 0) {
        "TRACES FOUND (registry):"
        $regHits | Sort-Object | ForEach-Object { "  $_" }
        $found = $true
    } else {
        "No new entries in HKCU with ITDoku, the package folder or the logo folder."
    }
    if ($fileHits) {
        "Changed since the start (can also come from other activity; names with 'zzzqa' are certainly from the test):"
        $fileHits | ForEach-Object { "  $($_.FullName)" }
        if ($fileHits | Where-Object { $_.Name -match '(?i)zzzqa' }) { $found = $true }
    } else {
        "No changes under 'Recent' and in the thumbnail cache."
    }
    if ($found) { exit 1 }
} finally {
    Remove-Item $runDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $selfKey) { Remove-Item $selfKey -Recurse -Force }
}
