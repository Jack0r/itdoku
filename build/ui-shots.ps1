#Requires -Version 5.1
<#
.SYNOPSIS
  Nimmt jeden Schritt der Oberflaeche als PNG auf (Vorher/Nachher-Vergleich bei Aenderungen am Design).
.DESCRIPTION
  Startet ITDoku, fuellt Schritt 1 mit Testwerten (Kunde "ZZZ QA Oberflaeche", Zielbereich nur 127.0.0.1),
  zeigt "Erweitert", jede Art von Zugangsdaten und die Systemsuche. Mit -Run wird localhost zusaetzlich
  ausgelesen (nur lesend) und Auslesen/Ergebnis aufgenommen. Der Laufordner (schon der Schritt Systeme legt
  einen an) liegt immer in einem eigenen Ordner OutDir\lauf-<guid> und wird am Ende geloescht.
  Gesteuert ueber UI Automation (AutomationId bzw. Name); aufgenommen per PrintWindow, also auch hinter
  anderen Fenstern. Gewartet wird auf Zustaende (Element da, Knopf frei), nicht auf feste Zeiten; nur vor
  jeder Aufnahme eine kurze Pause, bis die Einblend-Animation (hoechstens 260 ms) durch ist.
.NOTES
  Ausgabe standardmaessig unter artifacts\ui-shots (von Git ignoriert).
#>
param(
    [string]$Exe = (Join-Path $PSScriptRoot '..\src\ItDoku.App\bin\Release\net10.0-windows\ITDoku.exe'),
    [string]$OutDir = (Join-Path $PSScriptRoot '..\artifacts\ui-shots'),
    [switch]$Run,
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
    throw "Zeitueberschreitung: $What"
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
    $b = Wait-Until { $x = Get-Button $Name; if ($x -and $x.Current.IsEnabled -and -not $x.Current.IsOffscreen) { $x } } "Knopf '$Name' bereit"
    $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function Set-Field([string]$Id, [string]$Value) {
    $e = Wait-Until { Find-ById $Id } "Feld $Id"
    $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Value)
}
function Save-Shot([string]$Name) {
    Start-Sleep -Milliseconds 400   # Einblend-Animation abwarten (siehe oben)
    $h = [IntPtr]$script:win.Current.NativeWindowHandle
    $r = New-Object ShotNative+RECT; [ShotNative]::GetWindowRect($h, [ref]$r) | Out-Null
    $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc()
    [ShotNative]::PrintWindow($h, $dc, 2) | Out-Null
    $g.ReleaseHdc($dc); $g.Dispose()
    $bmp.Save((Join-Path $OutDir "$Name.png")); $bmp.Dispose()
    "  $Name.png"
}

# Eigener, eindeutiger Laufordner: Am Ende wird nur geloescht, was dieser Aufruf angelegt hat.
$runDir = Join-Path $OutDir ('lauf-' + [guid]::NewGuid().ToString('N'))
$p = Start-Process $Exe -PassThru
try {
    $script:win = Wait-Until {
        $c = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $p.Id)
        $A::RootElement.FindFirst($Scope::Children, $c)
    } 'Hauptfenster'
    Wait-Until { Find-ById 'Customer' } 'Schritt Projekt' | Out-Null
    Save-Shot '1-projekt'

    Set-Field 'Customer' 'ZZZ QA Oberflaeche'
    Set-Field 'Ranges' '127.0.0.1'
    # Immer in den eigenen Wegwerf-Ordner: Schon der Schritt Systeme legt einen Lauf an.
    Set-Field 'OutputDirectory' $runDir
    $exp = (Find-ById 'Advanced').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $exp.Expand()
    Wait-Until { $exp.Current.ExpandCollapseState -eq 'Expanded' -and (Find-ById 'NetworkDevices') } 'Erweitert offen' | Out-Null
    # Ans Ende blaettern, damit der aufgeklappte Bereich im Bild ist.
    $scroll = (Find-ById 'ProjectScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
    Wait-Until { $scroll.SetScrollPercent(-1, 100); $scroll.Current.VerticalScrollPercent -ge 99 } 'Erweitert sichtbar' | Out-Null
    Save-Shot '1b-erweitert'
    $scroll.SetScrollPercent(-1, 0)
    $exp.Collapse()

    Invoke-Button 'Weiter'
    Wait-Until { Find-ByName 'Betriebssystem' $Types::Text } 'Ergebnis der Vorabpruefung' | Out-Null
    Save-Shot '2-vorabpruefung'

    Invoke-Button 'Weiter'
    $combo = Wait-Until { Find-ById 'CredentialKind' } 'Schritt Zugangsdaten'
    # Geheimnis darf ueber UI Automation nicht lesbar sein; Positivkontrolle: das Benutzerfeld schon.
    Set-Field 'CredentialUser' 'ZZZQA\pruefer'
    $userValue = (Find-ById 'CredentialUser').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    if ($userValue -ne 'ZZZQA\pruefer') { throw "Positivkontrolle: Benutzerfeld nicht lesbar ('$userValue')" }
    $secret = Find-ById 'CredentialSecret'
    $secret.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('ZZZ-nicht-lesbar')
    $leak = $null
    try { $leak = $secret.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch { }
    if ($leak) { throw 'Kennwortfeld ist per UI Automation lesbar' }
    '  Kennwortfeld per UI Automation nicht lesbar (Benutzerfeld schon)'
    Save-Shot '3-zugangsdaten'
    # Jede Art einmal waehlen; die Beschriftung des Geheimnis-Felds wechselt dabei immer.
    $cp = $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $cp.Expand()
    $items = @(Wait-Until {
        $i = @($combo.FindAll($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $Types::ListItem))))
        if ($i.Count -gt 1) { , $i }
    } 'Arten im Auswahlfeld')
    $cp.Collapse()
    for ($k = 1; $k -lt $items.Count; $k++) {
        $before = (Find-ById 'CredentialSecret').Current.Name
        $items[$k].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Wait-Until { (Find-ById 'CredentialSecret').Current.Name -ne $before } "Art $k angezeigt" | Out-Null
        Save-Shot ('3-zugangsdaten-art{0}' -f $k)
    }
    $items[0].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()

    Invoke-Button 'Weiter'
    # Suche fertig: "Auslesen starten" ist erst danach frei.
    Wait-Until { $b = Get-Button 'Auslesen starten'; $b -and $b.Current.IsEnabled } 'Systemsuche beendet' | Out-Null
    Save-Shot '4-systeme'

    if ($Run) {
        Invoke-Button 'Auslesen starten'
        Wait-Until { $x = Find-ById 'EventList'; $x -and -not $x.Current.IsOffscreen } 'Schritt Auslesen' | Out-Null
        Save-Shot '5-auslesen'
        Wait-Until { $x = Get-Button 'Neuer Lauf'; $x -and -not $x.Current.IsOffscreen } 'Lauf beendet' 600 | Out-Null
        Save-Shot '6-ergebnis'
    }
}
finally {
    if (-not $p.HasExited) {
        try { $script:win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() } catch { }
        if (-not $p.WaitForExit(15000)) { taskkill /PID $p.Id /T /F | Out-Null }
    }
    if (Test-Path $runDir) { Remove-Item -Recurse -Force $runDir }
}
"Aufnahmen in $OutDir"
