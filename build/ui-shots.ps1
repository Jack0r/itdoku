#Requires -Version 5.1
<#
.SYNOPSIS
  Captures every step of the UI as a PNG (before/after comparison when the design changes).
.DESCRIPTION
  Starts ITDoku, fills step 1 with test values (customer "ZZZ QA UI", target range only 127.0.0.1),
  shows "Advanced", the Devices step (discovery, every kind of credentials, a marked device). With -Run,
  localhost is additionally read (read-only) and reading/result are captured; with -Compare also the comparison
  with an empty earlier run created beforehand (only files in the run folder). The run folder (the Devices step
  already creates one) is always in its own folder OutDir\run-<guid> and is deleted at the end.
  Controlled via UI Automation (AutomationId or Name); captured via PrintWindow, so also behind
  other windows. Waits for states (element present, button enabled), not for fixed times; only a short
  pause before each capture until the fade-in animation (260 ms at most) is done.
.NOTES
  Output goes to artifacts\ui-shots by default (ignored by Git).
#>
param(
    [string]$Exe = (Join-Path $PSScriptRoot '..\src\ItDoku.App\bin\Release\net10.0-windows\ITDoku.exe'),
    [string]$OutDir = (Join-Path $PSScriptRoot '..\artifacts\ui-shots'),
    [switch]$Run,
    [switch]$Compare,
    [int]$TimeoutSeconds = 120
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class ShotNative {
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  public struct RECT { public int L, T, R, B; }
}
"@
[ShotNative]::SetProcessDPIAware() | Out-Null
$A = [System.Windows.Automation.AutomationElement]
$Scope = [System.Windows.Automation.TreeScope]
$Types = [System.Windows.Automation.ControlType]
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function Wait-Until([scriptblock]$Condition, [string]$What, [int]$Seconds = $TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try { $r = & $Condition; if ($r) { return $r } } catch { }
        Start-Sleep -Milliseconds 150
    }
    throw "Timeout: $What"
}

function Find-ById([string]$Id) {
    $script:win.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, $Id)))
}
function Find-ByName([string]$Name, $Type) {
    $c = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, $Name)
    if ($Type) { $c = New-Object System.Windows.Automation.AndCondition($c, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $Type))) }
    $script:win.FindFirst($Scope::Descendants, $c)
}
function Get-Button([string]$Name) { Find-ByName $Name $Types::Button }
function Invoke-Button([string]$Name) {
    $b = Wait-Until { $x = Get-Button $Name; if ($x -and $x.Current.IsEnabled -and -not $x.Current.IsOffscreen) { $x } } "button '$Name' ready"
    $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function Set-Field([string]$Id, [string]$Value) {
    $e = Wait-Until { Find-ById $Id } "field $Id"
    $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Value)
}
function Save-Shot([string]$Name) {
    Start-Sleep -Milliseconds 400   # wait for the fade-in animation (see above)
    $h = [IntPtr]$script:win.Current.NativeWindowHandle
    $r = New-Object ShotNative+RECT; [ShotNative]::GetWindowRect($h, [ref]$r) | Out-Null
    $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc()
    [ShotNative]::PrintWindow($h, $dc, 2) | Out-Null
    $g.ReleaseHdc($dc); $g.Dispose()
    $bmp.Save((Join-Path $OutDir "$Name.png")); $bmp.Dispose()
    "  $Name.png"
}

# The window that shows the Project step with this label on the button: shortly after the start the process can still
# have another top-level window, and after a change of the language the old one for a moment.
function Get-MainWindow([string]$NextLabel) {
    $customer = New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, 'Customer')
    $next = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, $NextLabel)
    Wait-Until {
        $c = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $p.Id)
        $all = @($A::RootElement.FindAll($Scope::Children, $c) | Where-Object { $_.FindFirst($Scope::Descendants, $customer) })
        if ($all.Count -eq 1 -and $all[0].FindFirst($Scope::Descendants, $next)) { return $all[0] }
    } "one main window with Project step and '$NextLabel'"
}
function Select-Language([string]$Label, [string]$NextLabel) {
    $box = Find-ById 'Language'
    $ec = $box.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $ec.Expand()
    $item = Wait-Until { $box.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, $Label))) } "language $Label"
    $item.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    $script:win = Get-MainWindow $NextLabel
}

# Own, unique run folder: at the end only what this call created is deleted.
$runDir = Join-Path $OutDir ('run-' + [guid]::NewGuid().ToString('N'))
if ($Compare) {
    # Earlier run of the same customer (empty): this makes the comparison card appear in the result.
    $earlier = Join-Path $runDir 'ZZZ QA UI\2000-01-01_000000'
    New-Item -ItemType Directory -Force -Path (Join-Path $earlier 'raw') | Out-Null
    Set-Content -Path (Join-Path $earlier 'run.json') -Encoding ASCII -Value '{ "Customer": "ZZZ QA UI", "Started": "2000-01-01T00:00:00+00:00", "Language": "English" }'
    # Without raw data and document a run counts as aborted and is not offered: placeholder for the document.
    Set-Content -Path (Join-Path $earlier ('IT-Documentation_ZZZ QA UI_' + ([datetimeoffset]'2000-01-01T00:00:00+00:00').ToLocalTime().ToString('yyyy-MM-dd') + '.html')) -Encoding ASCII -Value '<html></html>'
}
$p = Start-Process $Exe -PassThru
try {
    $script:win = Get-MainWindow 'Next'
    Save-Shot '1-project'

    Set-Field 'Customer' 'ZZZ QA UI'
    Set-Field 'Ranges' '127.0.0.1'
    # Always into the own throwaway folder: the Devices step already creates a run.
    Set-Field 'OutputDirectory' $runDir
    # The language builds a new window; what was entered must still be there, and the program must stay open.
    Select-Language 'Deutsch' 'Weiter'
    Save-Shot '1a-project-german'
    Select-Language 'English' 'Next'
    foreach ($f in @(@('Customer', 'ZZZ QA UI'), @('Ranges', '127.0.0.1'), @('OutputDirectory', $runDir))) {
        $v = (Find-ById $f[0]).GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
        if ($v -ne $f[1]) { throw "$($f[0]) lost after the change of the language: '$v'" }
    }
    '  Language changed to German and back, entries kept'
    $exp = (Find-ById 'Advanced').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $exp.Expand()
    Wait-Until { $exp.Current.ExpandCollapseState -eq 'Expanded' -and (Find-ById 'NetworkDevices') } 'Advanced open' | Out-Null
    # Scroll to the end so that the expanded area is in the picture.
    $scroll = (Find-ById 'ProjectScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
    Wait-Until { $scroll.SetScrollPercent(-1, 100); $scroll.Current.VerticalScrollPercent -ge 99 } 'Advanced visible' | Out-Null
    Save-Shot '1b-advanced'
    $scroll.SetScrollPercent(-1, 0)
    $exp.Collapse()

    Invoke-Button 'Next'
    Wait-Until { Find-ByName 'Operating system' $Types::Text } 'preflight result' | Out-Null
    Save-Shot '2-preflight'

    Invoke-Button 'Next'
    $combo = Wait-Until { Find-ById 'CredentialKind' } 'Devices step'
    # Discovery done: "Start reading" is only enabled afterwards.
    Wait-Until { $b = Get-Button 'Start reading'; $b -and $b.Current.IsEnabled } 'device discovery finished' | Out-Null
    Save-Shot '3-devices'
    # The secret must not be readable via UI Automation; positive control: the user field is.
    Set-Field 'CredentialUser' 'ZZZQA\auditor'
    $userValue = (Find-ById 'CredentialUser').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    if ($userValue -ne 'ZZZQA\auditor') { throw "Positive control: user field not readable ('$userValue')" }
    $secret = Find-ById 'CredentialSecret'
    $secret.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('ZZZ-not-readable')
    $leak = $null
    try { $leak = $secret.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch { }
    if ($leak) { throw 'Password field is readable via UI Automation' }
    '  Password field not readable via UI Automation (user field is)'
    Save-Shot '3a-credentials'
    # Choose every kind once; the label of the secret field changes every time.
    $cp = $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $cp.Expand()
    $items = @(Wait-Until {
        $i = @($combo.FindAll($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $Types::ListItem))))
        if ($i.Count -gt 1) { , $i }
    } 'kinds in the selection box')
    $cp.Collapse()
    for ($k = 1; $k -lt $items.Count; $k++) {
        $before = (Find-ById 'CredentialSecret').Current.Name
        $items[$k].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Wait-Until { (Find-ById 'CredentialSecret').Current.Name -ne $before } "kind $k shown" | Out-Null
        Save-Shot ('3a-credentials-kind{0}' -f $k)
    }
    $items[0].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    $hints = (Find-ById 'CredentialHints').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $hints.Expand()
    Wait-Until { $hints.Current.ExpandCollapseState -eq 'Expanded' } 'hints open' | Out-Null
    Save-Shot '3b-hints'
    $hints.Collapse()

    # The table is read-only (live grouping); the checkbox in the row must still toggle.
    $check = Wait-Until { Find-ByName 'Select 127.0.0.1 for reading' $Types::CheckBox } 'checkbox of the row'
    $toggle = $check.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    $before = $toggle.Current.ToggleState
    $toggle.Toggle()
    Wait-Until { $toggle.Current.ToggleState -ne $before } 'checkbox toggled' | Out-Null
    $toggle.Toggle()
    Wait-Until { $toggle.Current.ToggleState -eq $before } 'checkbox toggled back' | Out-Null
    '  Checkbox in the read-only table toggles'

    # Mark the first device: what it needs appears below.
    $row = Wait-Until {
        (Find-ById 'TargetsGrid').FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $Types::DataItem)))
    } 'row in the device list'
    $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Wait-Until { $x = Find-ById 'MarkedNeeds'; $x -and -not $x.Current.IsOffscreen } 'hint on the marked device' | Out-Null
    Save-Shot '3c-marked'

    if ($Run) {
        # Vault (real encryption): create it and add a BMC profile with the checkbox. BMC, because it never goes to the
        # own computer and therefore does not change the run.
        $vaultPassword = 'ZZZ-QA-Master-password-1'
        $vaultCheckName = 'Save profile ZZZQA-bmc in vault'
        $vc = (Wait-Until { Find-ById 'VaultCreate' } 'create vault').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
        $vc.Expand()
        Set-Field 'VaultNewPassword' $vaultPassword
        Set-Field 'VaultRepeatPassword' $vaultPassword
        Invoke-Button 'Create vault'
        Wait-Until { (Find-ById 'VaultStatus').Current.Name -like 'Vault created*' } 'vault created' | Out-Null
        $items[0].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $purpose = Wait-Until { Find-ById 'CredentialPurpose' } 'Use for selection'
        $pp = $purpose.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
        $pp.Expand()
        $bmc = Wait-Until { $purpose.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, 'Management boards only (BMC)'))) } 'purpose BMC'
        $bmc.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $pp.Collapse()
        Set-Field 'CredentialUser' 'ZZZQA-bmc'
        (Find-ById 'CredentialSecret').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('ZZZ-vault-secret')
        Invoke-Button 'Add profile'
        $vaultCheck = Wait-Until { Find-ByName $vaultCheckName $Types::CheckBox } 'Save in vault checkbox'
        $vaultCheck.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
        Wait-Until { $vaultCheck.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -eq 'On' } 'checkbox set' | Out-Null
        (Find-ById 'CredentialsScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern).SetScrollPercent(-1, 0)
        Save-Shot '3d-vault'

        Invoke-Button 'Start reading'
        Wait-Until { $x = Find-ById 'EventList'; $x -and -not $x.Current.IsOffscreen } 'reading step' | Out-Null
        Save-Shot '4-reading'
        Wait-Until { $x = Get-Button 'New run'; $x -and -not $x.Current.IsOffscreen } 'run finished' 600 | Out-Null
        Save-Shot '5-result'
        if ($Compare) {
            Invoke-Button 'Compare'
            # Done when "Open changes as HTML" is enabled (do not press it: it would start the browser).
            $openName = 'Open changes as HTML'
            # If the comparison fails, the card says "Comparison not possible ...": then abort instead of waiting for the time limit.
            $textType = New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
            $state = Wait-Until {
                $x = Get-Button $openName
                if ($x -and $x.Current.IsEnabled) { return 'ok' }
                foreach ($t in $script:win.FindAll($Scope::Descendants, $textType)) {
                    if ($t.Current.Name -like 'Comparison not possible*') { return $t.Current.Name }
                }
            } 'comparison finished'
            if ($state -ne 'ok') { throw "Comparison failed: $state" }
            Save-Shot '5b-comparison'
        }
        # Customer profile: saved at run start, without secrets; after "New run", "Load profile" loads it including the run list.
        $profileFile = Join-Path $runDir 'ZZZ QA UI\customer.json'
        if (-not (Test-Path $profileFile)) { throw 'customer.json is missing after the run' }
        $profileText = Get-Content -Raw $profileFile
        if ($profileText -like '*ZZZ-not-readable*') { throw 'customer.json contains the password' }
        if ($profileText -notlike '*127.0.0.1*') { throw 'Positive control: target range missing in customer.json' }
        '  customer.json without password (target range present)'
        $vaultFile = Join-Path $runDir 'ZZZ QA UI\customer-vault.json'
        if (-not (Test-Path $vaultFile)) { throw 'customer-vault.json is missing after the run' }
        $vaultText = Get-Content -Raw $vaultFile
        if ($vaultText -notlike '*itdoku-vault*') { throw 'Positive control: vault header missing' }
        foreach ($needle in 'ZZZ-vault-secret', 'ZZZQA-bmc', $vaultPassword) {
            if ($vaultText -like "*$needle*") { throw "customer-vault.json contains plain text ($needle)" }
        }
        if ($profileText -like '*ZZZ-vault-secret*') { throw 'customer.json contains the vault secret' }
        '  customer-vault.json encrypted (no plain text, header present)'
        Invoke-Button 'New run'
        Invoke-Button 'Load profile'
        # The card (Border) is not a UI Automation element: wait for the table inside it and scroll it into view.
        $runsGrid = Wait-Until { Find-ById 'ProfileRunsGrid' } 'customer profile with run list'
        $scroll = (Find-ById 'ProjectScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
        Wait-Until { $scroll.SetScrollPercent(-1, 100); -not $runsGrid.Current.IsOffscreen } 'run list visible' | Out-Null
        Save-Shot '6-customer-profile'

        # Next run: a wrong master password opens nothing, the right one brings the profile with its secret back.
        Invoke-Button 'Next'
        Wait-Until { Find-ByName 'Operating system' $Types::Text } 'preflight (second run)' | Out-Null
        Invoke-Button 'Next'
        Wait-Until { Find-ById 'VaultPassword' } 'vault present' | Out-Null
        $openName = 'Open vault'
        Set-Field 'VaultPassword' 'ZZZ-wrong-password'
        Invoke-Button $openName
        Wait-Until { (Find-ById 'VaultStatus').Current.Name -like '*wrong*' } 'wrong master password rejected' | Out-Null
        if (Find-ByName $vaultCheckName $Types::CheckBox) { throw 'Profile taken over despite wrong master password' }
        Set-Field 'VaultPassword' $vaultPassword
        Invoke-Button $openName
        Wait-Until { Find-ByName $vaultCheckName $Types::CheckBox } 'profile from the vault' | Out-Null
        '  Vault: wrong master password rejected, the right one brings the profile back'
        Save-Shot '7-vault-open'
    }
}
finally {
    if (-not $p.HasExited) {
        try { $script:win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() } catch { }
        if (-not $p.WaitForExit(15000)) {
            taskkill /PID $p.Id /T /F | Out-Null
            # Windows releases the open files (e.g. audit.jsonl) only after the process has ended.
            $p.WaitForExit(15000) | Out-Null
        }
    }
    if (Test-Path $runDir) { Remove-Item -Recurse -Force $runDir }
}
"Captures in $OutDir"
