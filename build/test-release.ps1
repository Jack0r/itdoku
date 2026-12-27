#Requires -Version 5.1
<#
.SYNOPSIS
  Checks the ZIP of publish.ps1 -Release as a user gets it: nothing in it that may not be passed on, it starts without the
  missing files and says so, the script completes it, and the protection against locked accounts works without them.
.NOTES
  After "dotnet build ItDoku.slnx -c Release" and "publish.ps1 -Release". The script gets the Microsoft package from the local
  NuGet folder; with -Online it downloads it as a user would.
#>
param([string]$Zip, [switch]$Online)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $Zip) { $Zip = (Get-ChildItem (Join-Path $root 'publish') -Filter 'ITDoku-*-win-x64.zip' | Sort-Object LastWriteTime | Select-Object -Last 1).FullName }
$nuget = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE '.nuget\packages' }
$restricted = 'microsoft.management.infrastructure.dll', 'microsoft.management.infrastructure.native.dll', 'microsoft.management.infrastructure.native.unmanaged.dll'
$work = Join-Path ([IO.Path]::GetTempPath()) ('itdoku-release-' + [guid]::NewGuid().ToString('N'))
$script:failed = 0
function Test-That([string]$What, [bool]$Ok) { if ($Ok) { "  ok: $What" } else { $script:failed++; "  FAILED: $What" } }

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # As stored: .NET turns "\" into "/" when it reads the names, so look at the bytes of the directory at the end.
    $bytes = [IO.File]::ReadAllBytes($Zip)
    $names = [Text.Encoding]::ASCII.GetString($bytes, [Math]::Max(0, $bytes.Length - 1MB), [Math]::Min(1MB, $bytes.Length))
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $work)
    $app = Join-Path $work 'ITDoku'
    $cli = Join-Path $app 'itdoku-cli.exe'

    "Contents of $(Split-Path $Zip -Leaf)"
    $all = Get-ChildItem $app -Recurse -File
    Test-That 'paths can be unpacked on every system' ($names.Contains('ITDoku/ITDoku.exe') -and -not $names.Contains('ITDoku\ITDoku.exe'))
    Test-That 'no file whose license forbids passing it on' (-not ($all | Where-Object { $_.Name -in ($restricted + 'sni.dll') }))
    foreach ($f in 'ITDoku.exe', 'itdoku-cli.exe', 'LICENSE.txt', 'NOTICE.md', 'THIRD-PARTY-LICENSES.txt', 'README.txt', 'get-microsoft-files.cmd', 'get-microsoft-files.ps1') {
        Test-That "$f is there" (Test-Path (Join-Path $app $f))
    }
    $sums = @{}
    foreach ($l in Get-Content (Join-Path $app 'SHA256SUMS.txt')) { $sums[$l.Substring(66)] = $l.Substring(0, 64) }
    $wrong = @($all | Where-Object { $_.Name -ne 'SHA256SUMS.txt' -and $sums[$_.FullName.Substring($app.Length + 1)] -ne (Get-FileHash $_.FullName).Hash })
    Test-That "checksums match ($($sums.Count) files)" ($wrong.Count -eq 0 -and $sums.Count -eq $all.Count - 1)

    'Without the files'
    $out = & $cli preflight (Join-Path $app 'Output') | Out-String
    Test-That 'preflight check runs' ($LASTEXITCODE -eq 0)
    Test-That 'preflight check names the script' ($out.Contains('get-microsoft-files.cmd'))
    $run = @('run', '--customer', 'ZZZ QA Release', '--target', 'localhost', '--output', (Join-Path $work 'Runs'))
    $out = '' | & $cli @run | Out-String
    Test-That 'reading Windows names the script and does not blame WinRM' ($out.Contains('get-microsoft-files.cmd') -and -not $out.Contains('DCOM'))
    $gui = Start-Process (Join-Path $app 'ITDoku.exe') '--smoke-exit' -PassThru
    if (-not $gui.WaitForExit(60000)) { taskkill /PID $gui.Id /T /F | Out-Null }
    Test-That 'window starts' ($gui.ExitCode -eq 0)

    # The tests of the logon errors, in a copy without the files. Left out: the one that reads this computer over CIM.
    $tests = Join-Path $work 'tests'
    Copy-Item (Join-Path $root 'tests\ItDoku.Tests\bin\Release\net10.0-windows') $tests -Recurse
    Get-ChildItem $tests -Recurse -File | Where-Object { $_.Name -in $restricted } | Remove-Item
    $log = & (Join-Path $tests 'ItDoku.Tests.exe') -class ItDoku.Tests.CodeReviewTests -class ItDoku.Tests.LdapPolicyTests -class ItDoku.Tests.SecurityReviewTests `
        -method- ItDoku.Tests.CodeReviewTests.Cim_connect_to_unreachable_host_throws | Out-String
    $exit = $LASTEXITCODE
    $count = if ($log -match 'Total: (\d+)') { [int]$Matches[1] } else { 0 }
    $testsOk = $exit -eq 0 -and $count -gt 100
    Test-That "wrong passwords are still recognized ($count tests)" $testsOk
    if (-not $testsOk) { $log -split "`n" | Where-Object { $_ -match 'FAIL|Total' } }

    'Script that fetches the files'
    $script = Join-Path $app 'get-microsoft-files.ps1'
    $damaged = Join-Path $work 'damaged.nupkg'
    $package = (Get-ChildItem (Join-Path $nuget 'microsoft.management.infrastructure.runtime.win\*\*.nupkg') | Select-Object -Last 1).FullName
    Copy-Item $package $damaged
    $z = [IO.Compression.ZipFile]::Open($damaged, 'Update')
    $name = 'runtimes/win-x64/native/' + $restricted[2]
    $z.GetEntry($name).Delete()
    $w = New-Object IO.StreamWriter($z.CreateEntry($name).Open()); $w.Write('changed'); $w.Dispose(); $z.Dispose()
    # A child process: its error must not end this script.
    $ErrorActionPreference = 'Continue'
    powershell -NoProfile -ExecutionPolicy Bypass -File $script -AcceptLicense -Source $damaged 2>&1 | Out-Null
    $refused = $LASTEXITCODE -ne 0
    $ErrorActionPreference = 'Stop'
    Test-That 'a changed file is refused, nothing is copied' ($refused -and -not (Test-Path (Join-Path $app $restricted[0])))
    $source = if ($Online) { @() } else { @('-Source', $package) }
    powershell -NoProfile -ExecutionPolicy Bypass -File $script -AcceptLicense @source | Out-Null
    Test-That 'the original is accepted' ($LASTEXITCODE -eq 0)
    'no' | powershell -NoProfile -ExecutionPolicy Bypass -File $script -Source $package | Out-Null
    Test-That 'without consent it stops' ($LASTEXITCODE -eq 1)
    $out = & $cli preflight (Join-Path $app 'Output') | Out-String
    Test-That 'afterwards nothing is missing' (-not $out.Contains('get-microsoft-files.cmd') -and $out.Contains('CIM files'))
    $out = '' | & $cli @run | Out-String
    Test-That 'afterwards this computer is read' ($LASTEXITCODE -eq 0 -and $out.Contains('0 failed'))
    Test-That 'only the four files were added' (@(Get-ChildItem $app -Recurse -File).Count -eq $all.Count + 4)
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:failed) { "$($script:failed) checks failed"; exit 1 }
'All checks passed'
