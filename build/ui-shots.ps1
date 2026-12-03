#Requires -Version 5.1
<#
.SYNOPSIS
  Nimmt jeden Schritt der Oberflaeche als PNG auf (Vorher/Nachher-Vergleich bei Aenderungen am Design).
.DESCRIPTION
  Startet ITDoku, fuellt Schritt 1 mit Testwerten (Kunde "ZZZ QA Oberflaeche", Zielbereich nur 127.0.0.1),
  zeigt "Erweitert", den Schritt Geraete (Suche, jede Art von Zugangsdaten, markiertes Geraet). Mit -Run wird
  localhost zusaetzlich ausgelesen (nur lesend) und Auslesen/Ergebnis aufgenommen; mit -Compare zusaetzlich der Vergleich
  mit einem vorher angelegten, leeren frueheren Lauf (nur Dateien im Laufordner). Der Laufordner (schon der
  Schritt Geraete legt einen an) liegt immer in einem eigenen Ordner OutDir\lauf-<guid> und wird am Ende geloescht.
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
if ($Compare) {
    # Frueherer Lauf desselben Kunden (leer): Damit erscheint im Ergebnis die Karte "Mit frueherem Lauf vergleichen".
    $earlier = Join-Path $runDir 'ZZZ QA Oberflaeche\2000-01-01_000000'
    New-Item -ItemType Directory -Force -Path (Join-Path $earlier 'raw') | Out-Null
    Set-Content -Path (Join-Path $earlier 'run.json') -Encoding ASCII -Value '{ "Customer": "ZZZ QA Oberflaeche", "Started": "2000-01-01T00:00:00+00:00" }'
    # Ohne Rohdaten und Dokument gilt ein Lauf als abgebrochen und wird nicht angeboten: Platzhalter fuer das Dokument.
    Set-Content -Path (Join-Path $earlier ('IT-Dokumentation_ZZZ QA Oberflaeche_' + ([datetimeoffset]'2000-01-01T00:00:00+00:00').ToLocalTime().ToString('yyyy-MM-dd') + '.html')) -Encoding ASCII -Value '<html></html>'
}
$p = Start-Process $Exe -PassThru
try {
    # Das Fenster nehmen, das den Schritt Projekt zeigt: Kurz nach dem Start kann der Prozess noch ein anderes
    # Fenster der obersten Ebene haben; an dem einmal gefundenen haengt sonst jede weitere Suche.
    $customer = New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, 'Customer')
    $script:win = Wait-Until {
        $c = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $p.Id)
        foreach ($w in $A::RootElement.FindAll($Scope::Children, $c)) {
            if ($w.FindFirst($Scope::Descendants, $customer)) { return $w }
        }
    } 'Hauptfenster mit Schritt Projekt'
    Save-Shot '1-projekt'

    Set-Field 'Customer' 'ZZZ QA Oberflaeche'
    Set-Field 'Ranges' '127.0.0.1'
    # Immer in den eigenen Wegwerf-Ordner: Schon der Schritt Geraete legt einen Lauf an.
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
    $combo = Wait-Until { Find-ById 'CredentialKind' } 'Schritt Geraete'
    # Suche fertig: "Auslesen starten" ist erst danach frei.
    Wait-Until { $b = Get-Button 'Auslesen starten'; $b -and $b.Current.IsEnabled } 'Geraetesuche beendet' | Out-Null
    Save-Shot '3-geraete'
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
    Save-Shot '3a-zugangsdaten'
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
        Save-Shot ('3a-zugangsdaten-art{0}' -f $k)
    }
    $items[0].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    $hints = (Find-ById 'CredentialHints').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $hints.Expand()
    Wait-Until { $hints.Current.ExpandCollapseState -eq 'Expanded' } 'Hinweise offen' | Out-Null
    Save-Shot '3b-hinweise'
    $hints.Collapse()

    # Die Tabelle ist schreibgeschuetzt (Live-Gruppierung); das Haekchen in der Zeile muss trotzdem schalten.
    $check = Wait-Until { Find-ByName '127.0.0.1 auslesen' $Types::CheckBox } 'Haekchen der Zeile'
    $toggle = $check.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    $before = $toggle.Current.ToggleState
    $toggle.Toggle()
    Wait-Until { $toggle.Current.ToggleState -ne $before } 'Haekchen umgeschaltet' | Out-Null
    $toggle.Toggle()
    Wait-Until { $toggle.Current.ToggleState -eq $before } 'Haekchen zurueck' | Out-Null
    '  Haekchen in der schreibgeschuetzten Tabelle schaltet'

    # Erstes Geraet markieren: Darunter erscheint, was es braucht.
    $row = Wait-Until {
        (Find-ById 'TargetsGrid').FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $Types::DataItem)))
    } 'Zeile in der Geraeteliste'
    $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Wait-Until { $x = Find-ById 'MarkedNeeds'; $x -and -not $x.Current.IsOffscreen } 'Hinweis zum markierten Geraet' | Out-Null
    Save-Shot '3c-markiert'

    if ($Run) {
        # Tresor (echte Verschluesselung): anlegen und ein BMC-Profil mit Haekchen hinzufuegen. BMC, weil es nie an den
        # eigenen Rechner geht und den Lauf damit nicht veraendert.
        $vaultPassword = 'ZZZ-QA-Hauptkennwort-1'
        $vaultCheckName = 'Profil ZZZQA-bmc im Tresor speichern'
        $vc = (Wait-Until { Find-ById 'VaultCreate' } 'Tresor anlegen').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
        $vc.Expand()
        Set-Field 'VaultNewPassword' $vaultPassword
        Set-Field 'VaultRepeatPassword' $vaultPassword
        Invoke-Button 'Tresor anlegen'
        Wait-Until { (Find-ById 'VaultStatus').Current.Name -like 'Tresor angelegt*' } 'Tresor angelegt' | Out-Null
        $items[0].GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $purpose = Wait-Until { Find-ById 'CredentialPurpose' } 'Auswahl Verwenden fuer'
        $pp = $purpose.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
        $pp.Expand()
        $bmc = Wait-Until { $purpose.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, 'Nur Management-Boards (BMC)'))) } 'Zweck BMC'
        $bmc.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $pp.Collapse()
        Set-Field 'CredentialUser' 'ZZZQA-bmc'
        (Find-ById 'CredentialSecret').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('ZZZ-tresor-geheim')
        Invoke-Button "Profil hinzuf$([char]0xFC)gen"
        $vaultCheck = Wait-Until { Find-ByName $vaultCheckName $Types::CheckBox } 'Haekchen Im Tresor speichern'
        $vaultCheck.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
        Wait-Until { $vaultCheck.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -eq 'On' } 'Haekchen gesetzt' | Out-Null
        (Find-ById 'CredentialsScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern).SetScrollPercent(-1, 0)
        Save-Shot '3d-tresor'

        Invoke-Button 'Auslesen starten'
        Wait-Until { $x = Find-ById 'EventList'; $x -and -not $x.Current.IsOffscreen } 'Schritt Auslesen' | Out-Null
        Save-Shot '4-auslesen'
        Wait-Until { $x = Get-Button 'Neuer Lauf'; $x -and -not $x.Current.IsOffscreen } 'Lauf beendet' 600 | Out-Null
        Save-Shot '5-ergebnis'
        if ($Compare) {
            Invoke-Button 'Vergleichen'
            # Fertig, wenn "Aenderungen als HTML oeffnen" frei ist (nicht druecken: wuerde den Browser starten).
            # Name mit Umlauten ueber Zeichencodes (Skript bleibt ASCII fuer Windows PowerShell 5.1).
            $openName = "$([char]0xC4)nderungen als HTML $([char]0xF6)ffnen"
            # Scheitert der Vergleich, steht "Vergleich nicht moeglich: ..." in der Karte: dann abbrechen statt bis zum Zeitlimit warten.
            $textType = New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
            $state = Wait-Until {
                $x = Get-Button $openName
                if ($x -and $x.Current.IsEnabled) { return 'ok' }
                foreach ($t in $script:win.FindAll($Scope::Descendants, $textType)) {
                    if ($t.Current.Name -like 'Vergleich nicht m*') { return $t.Current.Name }
                }
            } 'Vergleich fertig'
            if ($state -ne 'ok') { throw "Vergleich fehlgeschlagen: $state" }
            Save-Shot '5b-vergleich'
        }
        # Kundenprofil: beim Laufstart gespeichert, ohne Geheimnisse; nach "Neuer Lauf" laedt "Profil laden" es samt Laufliste.
        $profileFile = Join-Path $runDir 'ZZZ QA Oberflaeche\kunde.json'
        if (-not (Test-Path $profileFile)) { throw 'kunde.json fehlt nach dem Lauf' }
        $profileText = Get-Content -Raw $profileFile
        if ($profileText -like '*ZZZ-nicht-lesbar*') { throw 'kunde.json enthaelt das Kennwort' }
        if ($profileText -notlike '*127.0.0.1*') { throw 'Positivkontrolle: Zielbereich fehlt in kunde.json' }
        '  kunde.json ohne Kennwort (Zielbereich vorhanden)'
        $vaultFile = Join-Path $runDir 'ZZZ QA Oberflaeche\kunde-tresor.json'
        if (-not (Test-Path $vaultFile)) { throw 'kunde-tresor.json fehlt nach dem Lauf' }
        $vaultText = Get-Content -Raw $vaultFile
        if ($vaultText -notlike '*itdoku-tresor*') { throw 'Positivkontrolle: Kopf des Tresors fehlt' }
        foreach ($needle in 'ZZZ-tresor-geheim', 'ZZZQA-bmc', $vaultPassword) {
            if ($vaultText -like "*$needle*") { throw "kunde-tresor.json enthaelt Klartext ($needle)" }
        }
        if ($profileText -like '*ZZZ-tresor-geheim*') { throw 'kunde.json enthaelt das Tresor-Geheimnis' }
        '  kunde-tresor.json verschluesselt (kein Klartext, Kopf vorhanden)'
        Invoke-Button 'Neuer Lauf'
        Invoke-Button 'Profil laden'
        # Die Karte (Border) ist kein UI-Automation-Element: auf die Tabelle darin warten und sie ins Bild blaettern.
        $runsGrid = Wait-Until { Find-ById 'ProfileRunsGrid' } 'Kundenprofil mit Laufliste'
        $scroll = (Find-ById 'ProjectScroll').GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
        Wait-Until { $scroll.SetScrollPercent(-1, 100); -not $runsGrid.Current.IsOffscreen } 'Laufliste sichtbar' | Out-Null
        Save-Shot '6-kundenprofil'

        # Naechster Lauf: falsches Hauptkennwort oeffnet nichts, das richtige bringt das Profil mit Geheimnis zurueck.
        Invoke-Button 'Weiter'
        Wait-Until { Find-ByName 'Betriebssystem' $Types::Text } 'Vorabpruefung (zweiter Lauf)' | Out-Null
        Invoke-Button 'Weiter'
        Wait-Until { Find-ById 'VaultPassword' } 'Tresor vorhanden' | Out-Null
        $openName = "Tresor $([char]0xF6)ffnen"
        Set-Field 'VaultPassword' 'ZZZ-falsches-Kennwort'
        Invoke-Button $openName
        Wait-Until { (Find-ById 'VaultStatus').Current.Name -like '*falsch*' } 'falsches Hauptkennwort abgelehnt' | Out-Null
        if (Find-ByName $vaultCheckName $Types::CheckBox) { throw 'Profil trotz falschem Hauptkennwort uebernommen' }
        Set-Field 'VaultPassword' $vaultPassword
        Invoke-Button $openName
        Wait-Until { Find-ByName $vaultCheckName $Types::CheckBox } 'Profil aus dem Tresor' | Out-Null
        '  Tresor: falsches Hauptkennwort abgelehnt, richtiges bringt das Profil zurueck'
        Save-Shot '7-tresor-offen'
    }
}
finally {
    if (-not $p.HasExited) {
        try { $script:win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() } catch { }
        if (-not $p.WaitForExit(15000)) {
            taskkill /PID $p.Id /T /F | Out-Null
            # Erst nach dem Prozessende gibt Windows die offenen Dateien (z. B. audit.jsonl) frei.
            $p.WaitForExit(15000) | Out-Null
        }
    }
    if (Test-Path $runDir) { Remove-Item -Recurse -Force $runDir }
}
"Aufnahmen in $OutDir"
