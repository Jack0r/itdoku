#Requires -Version 5.1
<#
.SYNOPSIS
  Checks "itdoku-cli run --profile" against the real program: a customer profile (throwaway customer "ZZZ QA CLI" in a
  folder under %TEMP%) with localhost as a manually added system is read without the wizard; afterwards the run is in the
  run list and localhost among the known addresses, and the deselection is kept.
.NOTES
  Read-only against localhost (CIM over DCOM with the signed-in account), without a credential prompt: the profile has
  no templates and there is no vault (Console.ReadKey does not work with redirected input, so the prompts cannot be
  tested this way). Counter-checks: --profile with an unknown customer, together with --customer and with a profile of a
  newer version must end with exit 1 without creating a run folder.
  Start from cmd, Git Bash or Windows PowerShell.
#>
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cli = Join-Path $root "src\ItDoku.Cli\bin\$Configuration\net10.0-windows\itdoku-cli.exe"
if (-not (Test-Path $cli)) { throw "Not built: $cli (dotnet build ItDoku.slnx -c $Configuration)" }

$work = Join-Path $env:TEMP ('itdoku-cli-customer-' + [guid]::NewGuid().ToString('N'))
$output = Join-Path $work 'Output'
$customer = 'ZZZ QA CLI'
$customerDir = Join-Path $output $customer
$failed = @()
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "  ok: $what" } else { Write-Host "  FAIL: $what" -ForegroundColor Red; $script:failed += $what }
}
function Write-Profile([int]$version, [bool]$discovery = $false) {
    $profile = [ordered]@{
        Version = $version; Customer = $customer; Ranges = @(); Exclusions = @(); ManualTargets = @('localhost'); UseDiscovery = $discovery
        Deselected = @('10.0.0.7'); KnownTargets = @('10.0.0.7'); Credentials = @(); Runs = @()
    }
    New-Item -ItemType Directory -Force $customerDir | Out-Null
    # Without a BOM, as ITDoku writes it itself.
    [IO.File]::WriteAllText((Join-Path $customerDir 'customer.json'), ($profile | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}
function Run-Cli([string[]]$cliArgs, [string]$answer = $null) {
    # Messages on stderr are expected here; under "Stop", Windows PowerShell 5.1 would abort on them.
    $ErrorActionPreference = 'Continue'
    # Answer to the confirmation via standard input (ReadLine); without an answer there is no input.
    if ($answer) { $out = $answer | & $cli @cliArgs 2>&1 | ForEach-Object { "$_" } }
    else { $out = & $cli @cliArgs 2>&1 | ForEach-Object { "$_" } }
    return @{ Exit = $LASTEXITCODE; Text = ($out -join "`n") }
}
function Run-Folders { @(Get-ChildItem $customerDir -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'run.json') }) }

try {
    Write-Host 'Counter-checks (exit 1, no run folder):'
    $r = Run-Cli @('run', '--profile', 'ZZZ QA Unknown', '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'No customer profile') 'unknown customer rejected'
    Write-Profile 1
    $r = Run-Cli @('run', '--profile', $customer, '--customer', $customer, '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'cannot be combined') '--profile with --customer rejected'
    Write-Profile 99
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'newer ITDoku version') 'profile of a newer version rejected'
    Check ((Get-Content (Join-Path $customerDir 'customer.json') -Raw) -match '"Version":\s*99') 'profile of the newer version unchanged'
    Write-Profile 1
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output, '--dns', '10.0.0.53')
    Check ($r.Exit -eq 1 -and $r.Text -match 'add the range') '--dns outside the target range rejected'
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output, '--dns', 'dns.example.invalid')
    Check ($r.Exit -eq 1 -and $r.Text -match 'as an IP address') '--dns as a name rejected'
    Check ((Run-Folders).Count -eq 0) 'no run folder after a rejected --dns'
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output) 'n'
    Check ($r.Exit -eq 2 -and $r.Text -match 'localhost') 'confirmation shows the systems, "n" cancels (exit 2)'
    Check ((Run-Folders).Count -eq 0) 'no run folder created'

    Write-Host 'Run from the profile (localhost, discovery on in the profile, confirmation with "yes"):'
    Write-Profile 1 $true
    # 127.0.0.1 is in the added range; nothing is queried because the only target is a name (localhost).
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output, '--dns', '127.0.0.1') 'yes'
    Check ($r.Exit -in 0, 3) "run finished (exit $($r.Exit))"
    Check ($r.Text -match 'DNS[- ]servers?:\s+.*127\.0\.0\.1') 'confirmation names the DNS server'
    $runs = Run-Folders
    Check ($runs.Count -eq 1) 'exactly one run folder'
    # Windows PowerShell 5.1 passes a JSON array on as one object; only the pipeline unrolls it.
    $read = @((Get-Content (Join-Path $runs[0].FullName 'targets.json') -Raw -Encoding UTF8 | ConvertFrom-Json) | ForEach-Object { $_ })
    Check ($read.Count -eq 1 -and $read[0].Address -eq 'localhost') 'only localhost read (no discovery in 127.0.0.1)'
    $saved = Get-Content (Join-Path $customerDir 'customer.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Check (@($saved.Ranges).Count -eq 0) '127.0.0.1 not saved to the profile as a range'
    Check (@($saved.Runs).Count -eq 1 -and $saved.Runs[0].Path -eq $runs[0].Name) 'run in the run list (relative to the customer folder)'
    Check (@($saved.KnownTargets) -contains 'localhost' -and @($saved.KnownTargets) -contains '10.0.0.7') 'localhost known, previously known addresses kept'
    Check (@($saved.Deselected) -contains '10.0.0.7') 'deselection from the wizard kept'
    Check ($null -ne $saved.Saved) 'save time set'
    Check ($saved.Version -eq 3) 'profile written as version 3'
    Check (@($saved.DnsServers).Count -eq 1 -and $saved.DnsServers[0] -eq '127.0.0.1') '--dns saved to the profile'
    $html = Get-ChildItem $runs[0].FullName -Filter '*.html' -File | Select-Object -First 1
    Check ($null -ne $html) 'document (HTML) created'
    Check ($r.Text -notmatch 'customer profile not saved') 'profile saved without errors'
    $marker = 'ZZZQA-Edit-Introduction'
    Check ((Get-Content $html.FullName -Raw -Encoding UTF8) -notmatch $marker) 'without document edits no own introduction (counter-check)'
    $findingMarker = 'ZZZQA-Own-Finding'
    Check ((Get-Content $html.FullName -Raw -Encoding UTF8) -notmatch 'Findings and recommendations') 'without document edits no findings chapter (counter-check)'
    Check (@(Get-ChildItem $runs[0].FullName -Filter '*.xlsx' -File).Count -eq 0) 'without --excel no Excel file (counter-check)'
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output, '--confirm', 'no', '--excel', 'maybe')
    Check ($r.Exit -eq 1 -and $r.Text -match '--excel') '--excel with an invalid value rejected'
    Check ((Run-Folders).Count -eq 1) 'no run folder after a rejected --excel'

    # Document edits of the customer: the next run must apply them and put a copy into the run folder.
    $edits = [ordered]@{ Version = 1; Customer = $customer; Introduction = $marker; ManualFindings = @([ordered]@{ Priority = 'High'; Text = $findingMarker }) }
    [IO.File]::WriteAllText((Join-Path $customerDir 'edits.json'), ($edits | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))

    Write-Host 'Second run without confirmation (--confirm no), with document edits:'
    $before = @(Run-Folders | ForEach-Object Name)
    $r = Run-Cli @('run', '--profile', $customer, '--output', $output, '--confirm', 'no', '--excel', 'yes')
    Check ($r.Exit -in 0, 3) "run finished (exit $($r.Exit))"
    $saved = Get-Content (Join-Path $customerDir 'customer.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Check (@($saved.Runs).Count -eq 2) 'both runs in the run list'
    $second = @(Run-Folders | Where-Object { $before -notcontains $_.Name })
    Check ($second.Count -eq 1) 'exactly one new run folder'
    if ($second.Count -eq 1) {
        $html2 = Get-ChildItem $second[0].FullName -Filter '*.html' -File | Select-Object -First 1
        Check ($null -ne $html2 -and (Get-Content $html2.FullName -Raw -Encoding UTF8) -match $marker) 'document edits in the document (own introduction)'
        Check ($null -ne $html2 -and (Get-Content $html2.FullName -Raw -Encoding UTF8) -match "Findings and recommendations[\s\S]*$findingMarker") 'own finding in the findings chapter'
        Check (Test-Path (Join-Path $second[0].FullName 'edits.json')) 'copy of the document edits in the run folder'
        Check ($r.Text -notmatch 'Note:') 'no note about unreadable document edits'
        $xlsx = @(Get-ChildItem $second[0].FullName -Filter '*.xlsx' -File)
        Check ($xlsx.Count -eq 1 -and $r.Text -match 'Excel: ') 'with --excel yes one Excel file (and named in the output)'
    }
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
if ($failed.Count -gt 0) { Write-Host "$($failed.Count) check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.'
exit 0
