# IT-Dokumentations-Collector – Architektur- und Umsetzungsplan

Stand: 2026-11-28 · Version 2 (nach Abstimmung) · Status: Entwurf zur Freigabe

## 1. Ziel und harte Anforderungen

Eine portable Windows-Anwendung, die beim Kunden IT-Systeme **nur ausliest**, die Ergebnisse **lokal** ablegt und daraus eine bearbeitbare Dokumentation erzeugt, die als PDF an den Kunden geht.

| Anforderung | Konsequenz für die Architektur |
|---|---|
| Nur lesen, nie ändern | Read-only wird technisch erzwungen (Transport-Schicht), nicht nur per Konvention |
| Keine Daten ins Internet | Keine Telemetrie, kein Update-Check, keine CDNs; Verbindungen nur in freigegebene Netzbereiche |
| Portabel, keine Installation | Ordner/ZIP mit EXE, Start per Doppelklick, keine Adminrechte, keine Spuren im System |
| Einsatz auf Jump-Host beim Kunden | Kerberos über das Domänenkonto, AppLocker-tauglich, Ergebnisse nicht auf dem Kundenrechner liegen lassen |
| Alle gängigen Hersteller | Standards zuerst (Redfish, SNMP, CIM/WinRM, SSH), Herstellertiefe über **deklarative Geräteprofile** und Zusatzmodule |
| Fortschritt sichtbar | Ereignisstrom „[12/48] srv-dc01 · Windows · Dienste lesen …“ in der Oberfläche und im Log |
| Ergebnis bearbeitbar, Kunde bekommt PDF | Redaktion in der App + Word-Dokument aus Firmenvorlage + PDF (siehe 8) |

## 2. Was die Zielsysteme sprechen

| Bereich | Primäre Schnittstelle | Fallback |
|---|---|---|
| Server-Hardware (Dell iDRAC, HPE iLO, Fujitsu iRMC, Lenovo XCC, Supermicro, Cisco CIMC, Huawei/xFusion iBMC) | **Redfish** (REST/JSON; iDRAC 8/9, iLO 4 ab 2.30/5/6/7, iRMC S4–S6, XCC/XCC2) + OEM-Erweiterungen (`Oem.Dell`, `Oem.Hpe` …); umgesetzt in Etappe 2a mit Basic-Anmeldung (nur GET, keine Sitzung), nur lokalen Profilen und Sperre je Gerät | IPMI, SNMP mit Hersteller-MIBs, In-Band über das OS |
| Windows Server | **WinRM/CIM** (Kerberos) | CIM über **DCOM** für Altsysteme ohne WinRM |
| Active Directory | **LDAP** + PowerShell-Remoting auf einen DC (Replikation, GPOs, DNS) | – |
| Hyper-V / Failover-Cluster | PowerShell-Remoting (`Get-VM`, `Get-VMSwitch`); Failover-Cluster umgesetzt über CIM `root\MSCluster` (Etappe 1c, einmal je Cluster) | CIM-Namespace `root\virtualization\v2` |
| Veeam B&R | PowerShell-Modul auf dem VBR-Server per Remoting (Kerberos) | Veeam REST API (v12+), nur als Rückfall, da sie das Kennwort an ein selbstsigniertes, beim ersten Kontakt ungeprüftes Zertifikat sendet (Entscheidung Etappe 1c) |
| Linux | **SSH**, festes read-only Collector-Skript | – |
| Switches/Router/APs | **SNMP v2c/v3** (IF-, ENTITY-, LLDP-, CDP-, BRIDGE-, Q-BRIDGE-, IP-, IP-FORWARD-, LAG-, POWER-ETHERNET-MIB); umgesetzt in 3a (eigene Profiltypen, v3 vor v2c, nur an Netzwerkgeräte und nicht erkannte Systeme) | SSH-CLI (`show …`/`display …`), Hersteller-APIs |
| Firewalls (Sophos, Palo Alto, Fortinet, Cisco, OPNsense/pfSense, WatchGuard, Lancom) | Hersteller-API mit Read-only-Konto (Palo Alto XML/REST, FortiGate REST, Sophos Firewall XML-API, OPNsense API) | SNMP, SSH-CLI |
| WLAN/Controller (UniFi, Omada, Aruba Instant/Mobility Conductor, Cisco WLC/9800, Ruckus) | Lokale Controller-API bzw. SNMP am Controller | SNMP je AP |
| VMware | vSphere-Webdienst (SOAP, eng begrenzt: sechs Methoden, gesperrte Eigenschaften; umgesetzt in 2b). REST (`/api`) bewusst nicht: Snapshots, Hardware und Lizenzen gibt es nur über SOAP | **RVTools-Export importieren** (umgesetzt in 2b: Assistent und `--rvtools`, Live-Stand geht vor) |
| Proxmox VE | REST-API (HTTPS 8006, nur GET) mit API-Token (`PVEAuditor`), eigener Profiltyp „API-Token“; umgesetzt in 2c (Cluster einmal gelesen, Erkennung ohne Anmeldung über die Server-Kennung) | SSH (`pvesh get …`, mit der SSH-Familie) |
| Storage (Synology, QNAP, NetApp, Dell ME/Unity/PowerStore, HPE MSA/Alletra/Nimble, Fujitsu ETERNUS, Lenovo DE) | Hersteller-REST-API bzw. SSH-CLI mit `show`-Befehlen | SNMP |
| USV (APC, Eaton, Riello, CyberPower, Socomec, Vertiv, Legrand) | **SNMP**: RFC 1628 UPS-MIB + APC PowerNet-MIB + Eaton XUPS-MIB | USB-USVs über den angeschlossenen Host (PowerChute/Eaton IPP, NUT `upsc`) |

**Erkenntnis:** Fünf Protokoll-Bausteine (HTTP/REST, WinRM/CIM inkl. PowerShell-Remoting, SSH, SNMP, LDAP) tragen alles. Die Etappen in Abschnitt 10 folgen daher den Protokoll-Familien: Ist ein Baustein fertig, werden darauf viele Hersteller günstig.

**Cloud-verwaltete Geräte** (Meraki, Aruba Central, UniFi Site Manager, Sophos Central) liefern lokal oft nur SNMP/LLDP. Ihre Cloud-APIs bräuchten Internet und sind deshalb **nicht** im Umfang (offene Frage, Abschnitt 13).

## 3. Architekturentscheidung: direkt .NET-Anwendung

Entschieden: **.NET 10 (LTS bis Nov. 2028), WPF-Oberfläche, C#**, Ausgabe als portabler Ordner. Kein Umweg über ein reines PowerShell-Werkzeug.

### Warum das gut passt
- **Kein Constrained-Language-Problem für die Netzwerk-Teile:** SNMP (SharpSnmpLib), SSH (SSH.NET), HTTP und LDAP laufen als normaler .NET-Code. Der Sperrmodus von PowerShell auf dem Jump-Host betrifft sie nicht.
- **Windows-Tiefe bleibt erhalten:** CIM über `Microsoft.Management.Infrastructure` (WinRM und DCOM, Kerberos) direkt aus C#. Für Hyper-V, Veeam, AD-Details und Rollen wird das **PowerShell-SDK** eingebettet und baut **Remote-Runspaces** auf; die Skripte laufen auf dem Zielserver. Diese Remote-Skripte bleiben lesbare `.ps1`-Dateien, die du prüfen und erweitern kannst.
- Eine Codebasis, eine Oberfläche, typisiertes Datenmodell, gute Testbarkeit.

### Was dagegen spricht (und wie wir damit umgehen)
| Einwand | Umgang |
|---|---|
| Längerer Weg bis zum ersten Ergebnis | Etappe 0 liefert schon einen durchgehenden Lauf (Discovery → ein Collector → Dokument), danach wächst es in Breite |
| C# statt PowerShell | Windows-spezifische Logik bleibt in `.ps1`-Remote-Skripten; Herstellerwissen steckt in Profil-Dateien (JSON), nicht in C# |
| AppLocker sperrt EXEs außerhalb `Windows`/`Programme` | Gilt für jede Lösung; Code-Signing + Herausgeber-Regel (siehe 5) |
| Größe (~150–250 MB mit PowerShell-SDK) | Akzeptabel für USB-Stick; als Ordner, nicht als Single-File (s. u.) |
| .NET SDK auf dem Entwicklungsrechner nötig | Nur zum Bauen; auf dem Jump-Host läuft das Paket **self-contained** ohne installiertes .NET |

### Technische Festlegungen
- **Self-contained als Ordner, nicht Single-File:** Single-File entpackt native Bibliotheken nach `%TEMP%` (Spuren im Profil) und verträgt sich schlecht mit dem PowerShell-SDK.
- **WPF statt Web-Oberfläche:** Kein offener Port. Eine lokale Web-UI wäre auf einem Mehrbenutzer-Jump-Host (RDS) für andere angemeldete Benutzer erreichbar; WebView2 fehlt auf älteren Servern.
- **Mindest-Windows** des Jump-Hosts im Spike von Etappe 0 prüfen (Server 2016+ als Ziel).
- **Zusätzlich eine Kommandozeile** (`itdoku-cli`) auf demselben Kern: für automatisierte Tests und Wiederholläufe, kostet bei sauberer Schichtung fast nichts.

### Bibliotheken (alle MIT/Apache, vor Aufnahme jeweils Lizenz und Version vermerken)
Stand und Lizenzen: [docs/Abhaengigkeiten.md](docs/Abhaengigkeiten.md). SharpSnmpLib (SNMPv3 SHA-2/AES-256 per Test bestätigt), SSH.NET, Microsoft.PowerShell.SDK 7.6 (bringt CIM und DirectoryServices mit), DocumentFormat.OpenXml (Word und Excel; ClosedXML ist damit nicht nötig), CommunityToolkit.Mvvm (WPF), xUnit v3; später Cytoscape.js (Karte). **Nicht** PDFsharp/MigraDoc ab 6.5 (AGPL) und **nicht** QuestPDF (Lizenzpflicht ab Umsatzgrenze); der PDF-Weg wird in Etappe 0 gesondert entschieden.

**Ergebnis des Spikes (2026-11-28):** Eingebettetes PowerShell 7.6 startet im FullLanguage-Modus; das self-contained Paket (201 MB) hinterlässt laut `build/test-traces.ps1` (mit Gegenprobe) keine Dateien in Profilorten. Remote-Runspaces über WinRM/Kerberos sind auf dem Entwicklungsrechner (keine Domäne, WinRM aus) **nicht verifiziert**.

## 4. Aufbau

```
ITDoku/  (Repository)
  src/
    ItDoku.Core/            Datenmodell, Collector-Schnittstellen, Runner, Fortschritt, Audit-Log
    ItDoku.Transports/      SafeHttp, SafeSnmp, SafeSsh, SafeCim, SafePsRemoting, SafeLdap
    ItDoku.Collectors/      ein Projekt, Ordner je Familie (Windows, Redfish, Snmp, …) sowie
                            Discovery und Geräteprofile; wird erst aufgeteilt, wenn es zu groß wird
      Scripts/*.ps1         Remote-Skripte (eingebettet, signiert, Hash geprüft)
      Profiles/*.json       Geräteprofile: OID-Zuordnungen, CLI-Befehlslisten je Hersteller
    (Normalisierung, Korrelation und Netzwerkgraph liegen zunächst in ItDoku.Core)
    ItDoku.Report/          Word (Vorlage), PDF, HTML-Ansicht, Excel, draw.io
    ItDoku.App/             WPF-Oberfläche
    ItDoku.Cli/             Kommandozeile
  tests/                    xUnit, Fixtures (anonymisierte Rohdaten), Simulatoren-Setup
  build/                    Publish-, Signier- und Prüfsummen-Skripte
  docs/                     Datenblatt, Kunden-Voraussetzungen, Anleitung „Neuen Hersteller ergänzen“
```

Ausgeliefertes Paket: `ITDoku/ITDoku.exe` + Bibliotheken + `profiles/` + `templates/`; Ergebnisse in einem wählbaren Ausgabeordner (Standard: neben der EXE, also auf dem USB-Stick).

### Geräteprofile statt Code für jeden Hersteller
„Alle bekannten Hersteller“ ist nur machbar, wenn ein neuer Hersteller meist **eine Datei** ist und kein neuer Code:
- Zuordnung über SNMP `sysObjectID` (Enterprise-Nummer: Cisco 9, HPE/Aruba 11/14823/47196, Ubiquiti 41112, Sophos 2604/21067, Palo Alto 25461, Fortinet 12356, Juniper 2636, Lancom 2356, MikroTik 14988, Zyxel 890, Netgear 4526, Dell 674/6027, Extreme 1916, Huawei 2011 …), Redfish-`Vendor`, SSH-Banner.
- Profil enthält: Hersteller-OIDs (Seriennummer, Modell, Firmware, Sensoren), erlaubte CLI-Befehle und Parser, Besonderheiten (Paging abschalten per Sitzungsbefehl, z. B. `terminal length 0`).
- **Immer ein generischer Rückfall:** Unbekannte Geräte liefern trotzdem die Standard-MIBs (Ports, LLDP, MAC-Tabelle) und werden als „Profil fehlt“ markiert.
- **Mitschnitt-Funktion:** Für ein unbekanntes Gerät lässt sich ein SNMP-Walk/die CLI-Ausgabe der erlaubten Befehle (maskiert) speichern. Daraus entstehen neue Profile und Testdaten, ohne beim Kunden noch einmal hinzumüssen.

### Ablauf in der Oberfläche (Assistent)
1. **Projekt:** Kunde, Netzbereiche (CIDR/Listen), Ausschlüsse, Ausgabeordner.
2. **Vorabprüfung:** Windows-Version, Domäne/Benutzer, AppLocker-Status, Schreibrecht im Ausgabeordner, Erreichbarkeit je Netzbereich.
3. **Zugangsdaten-Profile:** Domänensysteme über das angemeldete Konto (Kerberos); eigene Profile für BMCs, SNMPv3, Linux, Switches, vCenter, Proxmox, Firewalls, Storage, USV. Nur im Arbeitsspeicher; Speichern auf dem Kundenrechner standardmäßig aus. Jedes Profil hat einen Zweck (alle Systeme außer Linux, nur Windows, nur BMC, nur Virtualisierung, nur Linux); jeder Collector nennt seinen Zweck, die Planung (`CollectorCatalog.Fits`) filtert danach. Neue Gerätearten (vSphere, Proxmox, SNMP) bekommen eigene Zwecke; Proxmox-Tokens sind ein eigener Profiltyp und gehen nur an Proxmox.
4. **Discovery:** Port-Check (22/80/161/443/623/5985/5986/8006/9392 …), Fingerprint, DNS-Namen; Ergebnisliste zum Bestätigen, Zuordnen der Zugangsprofile, Abwählen.
5. **Sammeln:** parallel, mit Fortschritt je Ziel und Schritt, Timeouts, Einzelfehler brechen den Lauf nicht ab; abbrechbar.
6. **Auswerten:** Normalisieren, Assets korrelieren (Seriennummer, BIOS-UUID, MAC, Hostname: „VM srv-app01 läuft auf esx02, das ist ein Dell R750 mit Service-Tag …, angeschlossen an sw-core Port 1/0/12“).
7. **Redaktion:** siehe 8.
8. **Export:** Word, PDF, Excel, draw.io, HTML-Ansicht.

### Collector-Vertrag
```csharp
public interface ICollector
{
    string Name { get; }                       // "redfish"
    Category Category { get; }                 // Hardware, Windows, Network, …
    Task<DetectResult> DetectAsync(Target t, DetectContext ctx, CancellationToken ct);
    Task<CollectResult> CollectAsync(Target t, CredentialRef cred, CollectContext ctx, CancellationToken ct);
}
```
Jedes Ergebnis wird zusätzlich roh gespeichert (`raw/<ziel>/<collector>.json`), damit Auswertung und Dokument ohne neuen Lauf verbessert werden können.

## 5. Einsatz auf dem Jump-Host

**Vorteile**
- **Kerberos-SSO** mit deinem Domänenkonto beim Kunden: Windows, AD, Hyper-V, Veeam ohne Passworteingabe und ohne `TrustedHosts`. Ziele per **FQDN** ansprechen (Kerberos braucht den Namen); die Discovery löst IPs per DNS (PTR) auf.
- Der Jump-Host erreicht meist auch Management-Netze (iDRAC/iLO, Switch-Management).

**Pflichten**
- **Keine Adminrechte, keine Spuren:** nichts installieren, keine Registry-/Systemeinstellungen, nichts ins Benutzerprofil (Konfiguration, SSH-Host-Keys, Temp-Dateien im Programm- bzw. Projektordner).
- **Restspuren der Oberfläche (bekannt, nicht vollständig vermeidbar):** Die Ordnerauswahl läuft ohne „zuletzt verwendet“ (`AddToRecent = false`); ob Windows dennoch ShellBags anlegt, ist nicht gemessen. „Word/HTML/Laufordner öffnen“ geht über den Explorer, und Word, Browser und Explorer führen eigene Verläufe. Die Ergebnisseite weist darauf hin. Der Spurentest prüft Dateien in typischen Profilorten und HKCU (neue oder geänderte Einträge, die auf ITDoku oder den Startordner verweisen, auch in Binärwerten wie ShellBags) beim Start von CLI und Oberfläche (`--smoke-exit`), aber nicht HKLM (BAM), Prefetch und keine Bedienung; offen ist ein Procmon-Lauf mit echter Bedienung.
- **Ergebnisse nicht auf dem Jump-Host:** Ausgabe auf den (BitLocker-verschlüsselten) USB-Stick oder in ein verschlüsseltes Archiv; am Ende eigene Temp-Dateien löschen und melden, falls etwas lokal verblieben ist.
- **Protokollierung beim Kunden:** Script Block Logging (Ereignis 4104) zeichnet die Remote-Skripte auf. Erwünscht (Transparenz), deshalb nie Passwörter im Skripttext oder als Argument, nur als Credential-Objekt.
- **EDR beim Kunden:** Läufe vorher ankündigen (Datenblatt, Abschnitt 11); Discovery ratenbegrenzt und abschaltbar.

### Code-Signing (noch kein Zertifikat vorhanden)
Signiert wird **einmal beim Bauen** auf dem Entwicklungsrechner, nie beim Kunden; der eingebettete Zeitstempel braucht beim Kunden kein Internet. Signiert werden EXE, DLLs und Remote-Skripte.

| Weg | Aufwand / Kosten (Richtwerte, vor Kauf prüfen) | Beim Kunden vertraut? | Bewertung |
|---|---|---|---|
| **Microsoft Artifact Signing** (früher „Trusted Signing“) | Abo, niedriger zweistelliger €-Betrag/Monat; Firmenprüfung, Verfügbarkeit prüfen | Ja | **Empfohlen**, wenn verfügbar: kein Token, gut automatisierbar |
| **OV-Zertifikat** einer CA (Certum, Sectigo, DigiCert …) | einige hundert €/Jahr; nur auf Hardware-Token/HSM | Ja | Bewährt |
| Selbstsigniert | kostenlos | Nein (Import beim Kunden = Systemänderung) | Nur Entwicklung/Test |

Bis zum Zertifikat: Entwicklung unsigniert, Signierschritt im Build schon vorhanden und mit Testzertifikat geübt. Kunden ohne AppLocker/WDAC (häufig) sind nicht betroffen; bei Kunden mit AppLocker liefert die Vorabprüfung eine klare Meldung und wir eine Vorlage für die Herausgeber-Regel.

## 6. Read-only und Sicherheit

### Technisch erzwungen (Transport-Schicht, alle Collectors müssen darüber gehen)
- **SafeHttp:** nur `GET`; Ausnahmen nur für ausdrücklich gelistete Login-/Logout-Endpunkte (vCenter-Session, Veeam-Token, Redfish-Session schließen; Proxmox braucht keine: das API-Token steht im Header). Alles andere wird abgelehnt, bevor eine Anfrage rausgeht.
- **SafeSnmp:** nur GET/GETBULK; die Transport-Klasse bietet gar kein SET an und liest nur unterhalb einer festen OID-Freigabeliste (Standard-MIBs, CDP; nie `1.3.6.1.6.3`).
- **SafeSsh (Netzwerkgeräte, Storage-CLI):** Befehle nur aus der Allowlist des Profils (`show …`, `display …`, `get …`); kein Konfigurationsmodus, Zeichen wie `;`, `|`, `>` abgelehnt.
- **Linux:** ein festes, mitgeliefertes Collector-Skript (per `sh -s`), dessen SHA256 im Paket gepinnt ist; `sudo` nur `sudo -n` für die darin gelisteten Befehle.
- **SafeCim / SafePsRemoting:** nur Abfragen (`Get-*`, CIM-Queries); kein `Invoke-CimMethod`. Ein Test prüft per PowerShell-AST alle Remote-Skripte auf verändernde Befehle (`Set-`, `New-`, `Remove-`, `Start-`, `Stop-` …).
- **Architekturtest:** Collectors dürfen keine eigene Netzwerkverbindung öffnen (kein direkter `HttpClient`, `Socket`, `SshClient`); geprüft per Test über die Abhängigkeiten.
- **Bekannte Fallen vermeiden:** kein `Win32_Product` (löst MSI-Konsistenzprüfung/Reparatur aus) → Software aus der Registry; kein `apt update`/`yum makecache`; Redfish-Sessions vermeiden bzw. immer schließen (wenige Session-Slots; Etappe 2a nutzt deshalb Basic-Anmeldung).
- **Kontosperren verhindern:** Nach einer fehlgeschlagenen Anmeldung wird das Profil für den Rest des Laufs nicht mehr verwendet.

### Kein Datenabfluss
- Keine Telemetrie, kein Update-Check, keine Online-Ressourcen; HTML und Word-Vorlagen enthalten alles eingebettet.
- Das eingebettete PowerShell-SDK: Telemetrie aus (`POWERSHELL_TELEMETRY_OPTOUT=1`, `POWERSHELL_UPDATECHECK=Off` im Prozess gesetzt).
- **Zielbereich-Sperre:** Verbindungen nur zu Adressen in den angegebenen Bereichen; öffentliche IPs standardmäßig blockiert (zentral in der Transport-Schicht).
- **Abnahmetest:** Lauf mit Verbindungsmitschnitt (`netstat`/Firewall-Log) belegt, dass keine Verbindung außerhalb der Zielbereiche entsteht.
- Keine Garantieabfragen bei Herstellern; stattdessen Seriennummern-Liste für die manuelle Prüfung.

### Schutz der Ergebnisse
- Geheimnisse in Konfigurationen werden **maskiert** (Cisco `secret`/`password`, SNMP-Communities, PSKs, Hashes, API-Keys).
- **Audit-Log** je Lauf: Ziele, Abfragen/Befehle, verwendetes Profil (ohne Passwort), Dauer, Fehler. Belegt dem Kunden, dass nur gelesen wurde.

### Empfohlene Leserechte beim Kunden
| System | Konto/Rolle |
|---|---|
| iDRAC / iLO / iRMC / XCC | eigener Benutzer „Read Only“ / iLO nur „Login“ |
| vSphere | Rolle „Read-only“ auf vCenter-Ebene (eigenes SSO-Konto), dazu „Global.Licenses“ für die Lizenzen; ESXi ohne vCenter: lokaler Benutzer mit „Read-only“ |
| Proxmox | API-Token mit `PVEAuditor` |
| Veeam | „Backup Viewer“ + Remoting-Recht auf dem VBR-Server |
| Netzwerk | SNMPv3 authPriv mit Read-View; SSH-Benutzer mit Read-only-Rolle |
| Palo Alto / FortiGate / Sophos | Read-only-Admin bzw. API-Profil nur lesen (Sophos: API muss beim Kunden aktiviert und die IP des Jump-Hosts freigegeben sein) |
| Windows | Ehrlich: Dienste, Software, Ereignisse remote brauchen meist lokale Admin-Rechte. Alternative: JEA-Endpunkt nur mit Get-Befehlen |
| AD | Normales Domänenkonto liest das meiste; Replikation/GPO über Remoting auf einen DC |

## 7. Inhalte je Bereich (Auszug, wird bei der Umsetzung ergänzt)

- **Server-Hardware:** Modell, Seriennummer/Service-Tag, BIOS/BMC-Firmware, CPUs, DIMMs, RAID-Controller, Laufwerke mit Zustand, Netzteile, Lüfter, Temperaturen, NICs mit MAC, Lizenz, Ereignisprotokoll (letzte Fehler).
- **Windows:** OS/Build, Patchstand, letzter Update-Zeitpunkt, Neustart ausstehend, Rollen/Features, Software, Dienste (Auto aber gestoppt; Dienstkonten), geplante Aufgaben, lokale Admins, Freigaben, Datenträger/BitLocker, Netzwerk, Firewall-Profile, **Virenschutz** (Defender; Drittanbieter über Dienst-/Produktliste, da `SecurityCenter2` auf Servern fehlt), Zertifikate mit Ablauf, kritische Ereignisse (7 Tage), SMB1/TLS/RDP. Rollen: DNS, DHCP, IIS, SQL, Druck, WSUS, RDS, Zertifizierungsstelle.
- **Active Directory:** Forest/Domain-Level, FSMO, DCs, Sites/Subnetze, Replikation, Trusts, OUs, GPOs mit Verknüpfungen, privilegierte Gruppen, Kennwortrichtlinien inkl. FGPP, Benutzer-/Computerstatistik, krbtgt-Alter, LAPS, Papierkorb, Hinweis auf Entra Connect (ohne Cloudabfrage).
- **Linux:** Distribution/Kernel, Hardware, Speicher/Dateisysteme, Netzwerk, offene Ports, Dienste, Pakete und ausstehende Updates (nur aus Cache), Firewall, SELinux/AppArmor, Cronjobs, Benutzer mit Shell, Container.
- **Netzwerk:** Modell/Seriennummer/Firmware, Module/Stack-Mitglieder, Ports (Status/Speed/Beschreibung/Fehler), VLANs je Port, LAGs, LLDP/CDP, MAC-Tabelle, ARP, Routing, PoE, Konfiguration als Text (maskiert).
- **Firewalls:** Modell/Firmware/Lizenzen und Ablauf, Interfaces/Zonen, VPNs (Status, ohne Schlüssel), Regelanzahl, HA-Status, Routing.
- **WLAN:** Controller, APs mit Modell/Firmware/Standort/Uplink-Port, SSIDs (ohne Kennwort), Kanäle.
- **Hypervisor:** Hosts, Cluster, HA/DRS, Datastores/CSV, VMs (vCPU, RAM, Disks, **Snapshots/Checkpoints mit Alter**, Tools/Integrationsdienste, Gast-OS), virtuelle Switches/Portgruppen/VLANs, Lizenzen, Versionen.
- **Backup (Veeam):** Jobs (Zeitplan, letztes Ergebnis, Dauer, Aufbewahrung), Repositories mit Kapazität und Immutability, Proxies, Copy-/Tape-Jobs, SureBackup, Agent-Jobs, Lizenz, **Konfigurations-Backup**.
- **Storage:** Modell/Firmware, Controller, Pools/Volumes/LUNs mit Belegung, Laufwerke mit Zustand, Host-Mappings, Replikation, Snapshots, Ereignisse.
- **USV:** Modell, Seriennummer, Firmware, Nennleistung (VA/W), Last, Kapazität %, **Restlaufzeit**, Batteriezustand, Batteriepakete, **letzter Tausch/Herstelldatum → Batteriealter**, letzter Selbsttest, Temperatur, Spannungen. Batteriegröße (Ah) über lokale Modelltabelle, da selten in der MIB (3b: noch keine Tabelle, nur Einträge mit belegter Datenblattquelle sind vorgesehen).

## 8. Dokument: bearbeitbar für dich, PDF für den Kunden

Entschieden: **Word + PDF + HTML-Ansicht** wie unten beschrieben.

HTML ist sehr gut zum **Anschauen** (Suche, aufklappbare Tabellen, interaktive Netzwerkkarte), aber unbequem zum **Bearbeiten**, und das Seitenlayout fürs PDF ist mühsam. Daher drei Ebenen:

1. **Redaktion in der App (bleibt bei Neuläufen erhalten):** Abschnitte und einzelne Geräte ein-/ausblenden, eigene Texte je Abschnitt (Einleitung, Bewertung), **Befunde und Empfehlungen** mit Priorität (z. B. „Snapshot älter als 30 Tage“, „USV-Batterie 5 Jahre alt“; Vorschläge macht die App, du entscheidest), Kundenlogo, Ansprechpartner. Gespeichert im Projekt, nicht im Dokument, damit ein erneuter Lauf deine Arbeit nicht überschreibt.
2. **Word-Dokument (.docx) aus eurer Firmenvorlage (.dotx):** für den letzten Feinschliff in Word. Erzeugt ohne installiertes Office.
3. **PDF für den Kunden:** nach dem Feinschliff aus Word „Speichern als PDF“ (entschieden 28.11.2026: kein eigener PDF-Renderer in der App, PDFsharp ab 6.5 ist AGPL).

Zusätzlich für dich: **HTML-Ansicht** mit allen Details und interaktiver Karte, **Excel** mit allen Tabellen, **draw.io**-Dateien der Netzwerkkarte (Bilder davon landen auch im Word/PDF).

## 9. Netzwerkkarte

Datenquellen, kombiniert:
1. **LLDP/CDP** (SNMP oder CLI): direkte Kanten Gerät/Port ↔ Gerät/Port.
2. **MAC-Tabellen + ARP:** Server und Endgeräte ohne LLDP einem Switchport zuordnen; Ports mit vielen MACs als Uplinks erkennen.
3. **Hypervisor:** CDP/LLDP-Hinweise der ESXi-NICs, MACs der VMs und vSwitches.
4. **Server:** `lldpd` auf Linux, MACs/IPs der Windows-NICs, Redfish-NIC-MACs der BMCs.
5. **STP** (BRIDGE-MIB): Root-Bridge, blockierte Ports.
6. **Controller/Firewalls:** AP-Uplinks, Interfaces/Zonen.
7. **L3:** Interface-IPs, Subnetze, Routing, Gateways → logische Ansicht.

Ansichten **physisch** (Geräte, Kabel, Ports) und **logisch** (VLANs, Subnetze, Routing). Jede Kante trägt Quelle und Konfidenz („LLDP bestätigt“ / „aus MAC-Tabelle abgeleitet“).

## 10. Etappen (nach Protokoll-Familien)

Jede Etappe ist für sich nutzbar und baut auf den Transport-Bausteinen der vorherigen auf.

| Etappe | Inhalt | Ergebnis |
|---|---|---|
| **0 Fundament** | Repository, Projektstruktur, Build/Publish/Signieren (Testzertifikat), Kern (Modell, Runner, Fortschritt, Audit), Transport-Schicht mit Read-only-Erzwingung + Tests, Zielbereich-Sperre, Discovery, WPF-Assistent (Projekt → Vorabprüfung → Zugangsdaten → Discovery → Lauf → Ergebnis), Rohdaten-Ablage, einfaches Dokument (Word + PDF), **Datenblatt v1**. Spikes: PowerShell-SDK-Remoting auf dem Jump-Host, SNMPv3 SHA-2/AES-256, Mindest-Windows | Durchgehender Lauf mit einem ersten Collector (Windows-Basis) |
| **1 Windows-Familie** (CIM, PS-Remoting, LDAP) | Windows Server vollständig, Rollen, Virenschutz, Active Directory, Hyper-V + Failover-Cluster, Veeam | Kern jeder Windows-Umgebung dokumentiert |
| **2 REST-Familie** | **2a** Redfish (Dell, HPE, Fujitsu, Lenovo, Supermicro, Cisco, Huawei), Standard plus Dell-Service-Tag, weitere OEM-Felder später (umgesetzt); **2b** vSphere und **RVTools-Import** (beide umgesetzt); **2c** Proxmox VE (umgesetzt) | Hardware und Virtualisierung |
| **3 SNMP-Familie + Karte** | **3a** generisches Netzwerk über Standard-MIBs mit SNMPv3/v2c-Profilen (umgesetzt); **3b** USV, Geräteprofile (rund 20 Hersteller) und SNMP-Rückfall für Storage (umgesetzt); **3c** **Netzwerkkarte** physisch (umgesetzt: SVG in HTML mit eigenem Skript und in Word, draw.io, Uplink-Schwelle als Projekteinstellung, STP) + logisch (umgesetzt: Subnetze, Router über ipForwarding, sonst „Routing unbekannt“, VLAN aus Schnittstellennamen abgeleitet, überlappende Subnetze), Mitschnitt-Funktion (umgesetzt: je Lauf wählbar, gelesene Werte oder zusätzlich Herstellerbaum, maskiert als snmprec) | Netzwerk und USV, Topologie |
| **4 SSH-Familie** | **4a** Linux (umgesetzt: festes Skript mit SHA256 und statischer Prüfung, eigener Zweck „Nur Linux (SSH)“, Kennwort oder SSH-Schlüssel, Host-Schlüssel je Kunde nach erstem Kontakt, sudo -n je Lauf wählbar, Standard aus, Kapitel und Karten); **4b** Switch-/Router-CLI (umgesetzt für Cisco IOS/IOS-XE, Aruba-CX, ProCurve/ArubaOS-Switch, HPE Comware, Dell OS10: interaktive Geräte-Shell mit wörtlicher Befehlsliste, Abbruch im Konfigurationsmodus, Erkennung über Projektliste, SNMP oder Banner, eigener Zweck „Nur Netzwerkgeräte (SSH)“ mit optionalem enable-Kennwort, geschwärzte Konfiguration als Datei, Kapitel und Karte; offen: NX-OS, Juniper, Lancom, MikroTik u. a.); **4c** Storage-CLIs (umgesetzt für HPE MSA, Dell PowerVault ME, HPE Nimble/Alletra 6000, Fujitsu ETERNUS DX/AF: feste Befehle, Geräte-Shell mit Plattform-Prompt bzw. Exec bei Nimble, Erkennung über Projektliste oder SNMP, eigener Zweck „Nur Speichersysteme (SSH)“, geschwärzte Rohausgaben als Datei, Kapitel mit vom System gemeldeten Problemen; NetApp über REST in Etappe 5) | Konfigurationen und Details |
| **5 Hersteller-APIs** | **5b Teil 0** TLS-Zertifikate nach dem ersten Kontakt für alle HTTPS-Zugriffe (umgesetzt: SPKI-Fingerabdruck je Adresse und Port und Kunde, Abbruch im Handshake vor dem Senden von Zugangsdaten, gültige Kette ersetzt den Eintrag, Suche ungeprüft, „Vergessen“ unter „Erweitert“ und `itdoku-cli forget`); **5b Teil 1** WLAN-Controller UniFi (umgesetzt: eigener Zweck „Nur WLAN-Controller (API)“, Eintrag ohne Änderung der Zielart, Erkennung UniFi OS/selbst betrieben ohne Zugangsdaten, Integration-API mit Schlüssel und alte Sitzungs-API mit Kennwort für Versionen vor 10, Wächter mit Freigabeliste, gemeinsames WLAN-Modell mit Sites, Geräten, SSIDs, Netzen, RADIUS, Administratoren und Hinweisen; **5b Teil 2** TP-Link Omada (umgesetzt: Open API mit API-Schlüssel oder Client-ID:Secret im selben Profil der Plattform omada, Omada-ID ohne Anmeldung über /api/info oder im Eintrag `omada@<Omada-ID>`, Wächter mit Freigabeliste und eigenem Authorization-Header, nie die SSID-Einzelansicht mit Kennwort); **5b Teil 3** HPE Aruba (umgesetzt: AOS 8 und Instant über die REST-API, nur Benutzer und Kennwort, wörtliche Liste von Show-Befehlen ohne local-userdb, Konfiguration und Clients, Instant nur nach Erkennung ohne Zugangsdaten und nur an die eigene Adresse, eigener Tabellenleser für JSON- und Textausgabe); **5b Teil 4** Cisco WLC (4.0 umgesetzt: Schwärzung der 9800-Konfiguration mit Test belegt; 4a umgesetzt: Catalyst 9800 über RESTCONF, nur GET auf eine wörtliche Liste samt fields, nie der Konfigurationsbaum native, WLAN-Einträge nur benannte Felder, 401 nach angenommener Anfrage beendet das Lesen; 4b umgesetzt: 9800 über die SSH-CLI als Plattform cisco-9800-cli der Netzwerkgeräte, APs, Funk und WLANs aus Show-Befehlen, Sicherheit, VLANs, RADIUS und Konten aus der geschwärzten Konfiguration, von der Schwärzung gekürzte Zeilen werden nicht geraten, im WLAN-Kapitel RESTCONF vor CLI; 4c umgesetzt: AireOS-Controller über SNMP, erkannt an der sysObjectID, nur einzelne freigegebene Spalten mit gesperrten Schlüsselspalten, je Tabelle ein Walk und GET, Tabellen neben Schlüsselspalten zeilenweise, RADIUS per GET, fehlende Werte nie als „offen“, im Kapitel Netzwerkgeräte und WLAN-Controller; im Mitschnitt maskiert und ohne Herstellerbaum (auch beim 9800 und für den Airespace-Baum), dazu Sperren für Zugangsdaten und Clients der CISCO-LWAPP-AP-MIB)); **5c** Speicher-APIs (**5c.0** umgesetzt: Wächter je Hersteller mit wörtlicher Freigabeliste nur für GET, Zweck „Nur Speichersysteme (SSH, API)“ für beide Wege, Kennwort nur an eingetragene Systeme, gemeinsames Kapitel Speichersysteme, über die API gelesene Systeme nicht noch einmal unter SNMP; **5c.1** NetApp ONTAP umgesetzt: REST ab 9.8 mit Basic, 18 Anfragen mit festen Feldern und Obergrenze, ohne Fortsetzung, fehlende Rechte oder Felder kosten nur den Abschnitt, 401 nach Annahme beendet das Lesen; auch Lenovo DM/DG und Fujitsu ETERNUS AX/HX; **5c.2** Dell PowerStore umgesetzt: REST ab PowerStoreOS 2.0 mit Sitzung (Basic nur auf der Anmeldung, Abmelden als einziges POST), 22 Anfragen mit `select` und Obergrenze, Volumes mit Belegung ab 3.0, Hardware-Zustände, aktive Alarme; Dell Unity umgesetzt: REST ab Unity OE 5.0, Erkennung über basicSystemInfo vor dem Kennwort, Sitzung mit Cookies, Abmelden mit festem Inhalt, 31 Anfragen mit `fields`, **5c.3** HPE 3PAR/Primera/Alletra 9000/MP umgesetzt: WSAPI v1 als `hpe-3par` (8080) und `hpe-alletra` (443), Erkennung über /api vor dem Kennwort, Anmelden per POST nur mit festem Inhalt, Abmelden als einziges DELETE nur auf die eigene Sitzung, Schlüssel im Audit ersetzt, 16 Anfragen ohne Feldauswahl (Leser nimmt nur benannte Felder, nie CHAP), 403/5 sperrt, 403/6 beendet das Lesen, kein „OK“ ohne Hardware-Zustand; NetApp E-Series und Lenovo DE (SANtricity) umgesetzt: eingebettete Web Services an 8443 als `netapp-eseries` und `lenovo-de`, Erkennung über /devmgr/utils/about ohne Zugangsdaten (nur „runningAsProxy“: false), Basic je GET auf 17 wörtliche Anfragen, 401 sperrt nach einem Versuch, Ausfälle und Hardware-Zustände, „OK“ nur mit Beleg, ohne MEL, **5c.4** Synology DSM umgesetzt: DSM Web API ab DSM 7 als `synology-dsm` (5001), Erkennung über SYNO.API.Info ohne Kennwort, Anmelden per POST genau einmal mit festem Formular (`format=sid`, kein Geräte-Token), Sitzungs-ID nur in der Adresse über HTTPS, 16 wörtliche Leseaufrufe (API, Methode, Parameter; Version aus der gemeldeten Spanne), Code 400 sperrt, 2FA und Auto Block brechen ab, 105 kostet den Abschnitt, Sitzungsende beendet das Lesen, Abmelden immer, kein „OK“ (Lüfter und Netzteile über SNMP); Konto in administrators nötig; QNAP zurückgestellt, siehe offene Fragen); **5a** Firewalls über ihre API (FortiGate umgesetzt: eigener Wächter je Hersteller in der Transport-Schicht mit Freigabeliste für Methode, Pfad, Parameter und Inhalt, nur eingetragene Geräte, eigener Zweck „Nur Firewalls (API)“, API-Schlüssel bzw. Benutzer und Kennwort, gemeinsames Modell mit vollständiger Regelliste und Hinweisen; Palo Alto PAN-OS und Sophos SFOS umgesetzt; OPNsense zurückgestellt, siehe offene Fragen; pfSense und WatchGuard später), Controller (UniFi, Omada, Aruba, Cisco WLC), Storage-APIs (Synology, QNAP, NetApp, Dell, HPE, Lenovo, Fujitsu) | Tiefe bei Sicherheit, WLAN, Storage |
| **6 Dokument & Komfort** | **6a** Vergleich zweier Läufe (umgesetzt: eigener Bericht „Änderungen“ als Word und HTML im neueren Laufordner, Verweis im Hauptdokument, Knopf im Ergebnis-Schritt und `itdoku-cli compare`; Geräte über Seriennummer, MAC, Name, Adresse wiedererkannt, Server und BMC zusammengeführt; Versionen, AD, Firewall-Regeln mit Reihenfolge, Zeilenvergleich der geschwärzten Konfigurationen; Nicht-Gelesenes, anderes Datenformat, Abgewähltes und Geräte außerhalb einer vollständig beendeten Suche (`suche.json`) „nicht vergleichbar“ bzw. „erstmals erfasst“, nie „entfernt“ oder „neu“; weitere Bereiche wie Speicher, Hypervisor-VMs und Firewall-NAT später nach demselben Muster); **6b** Kundenprofil für Wiederholläufe (P1+P2 umgesetzt: `kunde.json` im Kundenordner ohne Geheimnisse mit Bereichen, Ausnahmen, Systemen von Hand, Geräteliste, Einstellungen, in der Zeile gewählten Plattformen, Abwahlen, bekannten Adressen, Zugangsprofilen als Vorlagen ohne Geheimnis und Laufliste; Kundenauswahl aus dem Ausgabeordner, Laden nur auf Knopfdruck, SNMP-Mitschnitt und sudo bleiben je Lauf; Speichern beim Laufstart mit Hinweis auf die Änderungen, ein Fehler dabei hält den Lauf nicht auf; im Schritt Geräte Plattform und Abwahl als Vorschlag, neue Adressen markiert, Vorlagen für Zugangsdaten, gerätegebundene nur nach neuer Markierung; Laufliste mit Lauf-ID in run.json, Pfaden relativ zum Kundenordner, Läufe im Kundenordner kommen von selbst dazu, Ablageorte je Kunde, „Pfad korrigieren“ und „Fehlende suchen“ nur mit passender run.json (Kunde und Lauf-ID), „Aus der Liste“ ändert nie den Ordner, eine unlesbare oder fremde kunde.json wird nie überschrieben; Läufe aus dem Profil stehen zum Vergleich bereit); P3 umgesetzt: optionaler Tresor je Kunde (`kunde-tresor.json`) mit eigenem Hauptkennwort (mindestens 12 Zeichen, PBKDF2-SHA256 mit 600.000 Durchläufen, AES-256-GCM, Kopf mitgeprüft, feste Parameter; Standard bleibt „nicht speichern“, DPAPI ungeeignet, da an Konto und Rechner gebunden), „Im Tresor speichern“ je Profil, bei SSH nur die Passphrase, Öffnen nur über eigenen Knopf, Speichern beim Laufstart als Zusammenführung, gerätegebundene Profile erst nach Markieren, Kundenwechsel und neuer Lauf schließen ihn; P4 umgesetzt: `itdoku-cli run --kunde <Name>` liest das Profil (Listen ergänzt die Befehlszeile, Einzelwerte überschreibt sie; Abwahl und Plattform je Gerät gelten weiter; Tresor nur gelesen, übrige Vorlagen abgefragt, gerätegebundene nie verwendet; zurückgeschrieben wie im Assistenten, ohne Vorlagen zu verlieren); **6c** Redaktion je Kunde (R1 umgesetzt: `redaktion.json` im Kundenordner mit ausgeblendeten Kapiteln und Geräten, Einleitung und Bewertung je Kapitel, Einleitung des Dokuments, Ansprechpartnern bei Kunde und Dienstleister und Logo (PNG oder JPEG, höchstens 2 MB); ausgeblendet wird das Gerät selbst (eigene Abfragen, Übersichtszeilen, Kartenknoten, Konfigurationsdateien), Abfragen für die ganze Umgebung (AD, vCenter, Veeam, WLAN, Proxmox) bleiben, Listen anderer Systeme können es weiter nennen; wiedererkannt wie im Laufvergleich, bei gleicher Adresse und anderem Namen als anderes Gerät; eigener Schritt „Redaktion“ aus dem Ergebnis und aus der Laufliste mit „Speichern und neu erzeugen“, Rückfrage bei nachbearbeitetem Word-Dokument; die draw.io-Datei wird dabei nicht neu geschrieben; jeder Lauf und `itdoku-cli report`/`run --kunde` übernehmen die Redaktion, eine Kopie im Laufordner hält das Dokument beim Neuschreiben gleich; R2 umgesetzt: Befundvorschläge aus den Rohdaten (alte Snapshots und Checkpoints, USV-Batterie, Zertifikate, Lizenzen und Support, freier Platz, Hardwarezustand und RAID, Veeam-Jobs und Konfigurationssicherung, AD-Replikation, krbtgt, SMB1, Telnet, SNMPv2c, Windows-Updates, Defender-Signaturen, Linux-Sicherheitsupdates), Schwellen je Kunde einstellbar mit den bisherigen Hinweiswerten als Standard; Entscheidungen (übernommen oder verworfen, eigene Priorität und Empfehlung) über einen stabilen Schlüssel aus Regel, Gerät und Objekt, damit Verworfenes in späteren Läufen verworfen bleibt; Kapitel „Befunde und Empfehlungen“ nur mit übernommenen und eigenen Befunden, ohne Befunde ausgeblendeter Kapitel; „abgelaufen“, Veeam-Fehler und neue Hardwarestörungen haben eigene Schlüssel, damit Verworfenes keine Verschärfung verdeckt; ausgeblendete Geräte liefern keine Vorschläge und fehlen auch im Änderungsbericht (beide Seiten, nach der Redaktion des neueren Laufs; ist deren Kopie unlesbar, entsteht kein Bericht)); **DNS-Namen** umgesetzt: eigener DNS-Client in der Transport-Schicht (A, AAAA, PTR; UDP, bei abgeschnittener Antwort TCP; Server nur im Zielbereich, jede Abfrage im Protokoll), DNS-Server des Kunden je Kunde im Profil bzw. `--dns`, Vorschläge ohne Abfrage (Domänencontroller, Systeme mit Port 53, private DNS-Server des Rechners; die Suche prüft dafür Port 53), Rückwärtsauflösung für alle Ziele (auch von Hand und aus dem Profil) mit Gegenprüfung beim selben Server („PTR veraltet?“), Anzeigename und Verbindungsname getrennt (verbunden wird über einen DNS-Namen nur, wenn Windows ihn auf dieselbe Adresse auflöst), Befundvorschlag für Server ohne oder mit abweichendem PTR (nur nach verbindlicher Antwort); später: Vergleich mehrerer DNS-Server; **Aufräumen** umgesetzt: Fmt-Helfer gegen unerwartete JSON-Typen und Zahlenüberlauf, jedes Kapitel einzeln abgesichert (Ersatzkapitel mit Hinweis), feste Grenzen für redaktion.json, Laufdateien nie hinter Verknüpfungen gelesen, `--run`/`--old` nur lokal, liegengebliebene Zwischendateien entfernt, Schrittanzeige der Redaktion aus der Laufliste; Änderungsbericht lässt die Bereiche ausgeblendeter Kapitel weg (AD, Firewall, Gerätekonfigurationen), mit Hinweis in der Vergleichsgrundlage; **Firmenvorlage** V1 umgesetzt: `firma.json` im Ausgabeordner (Name, Anschrift, Kontakt, Akzentfarbe, Vertraulichkeitsvermerk, Firmenlogo), je Kunde feldweise in der Redaktion überschreibbar (redaktion.json Aufbau 2), festes Design mit Deckblatt (Firmen- und Kundenlogo), Kopfzeile, Fußzeile „Seite x von y“ und Vermerk, Akzentfarbe automatisch lesbar (WCAG 4,5 : 1), Kopie im Laufordner; V2 umgesetzt: eigenes Fenster „Firmenvorlage …“ neben dem Ausgabeordner (Farbe mit Vorschau der eingegebenen und der verwendeten Farbe, Firmenlogo wählen/entfernen, eine unlesbare oder neuere `firma.json` wird nie überschrieben), Karte „Firmenangaben für diesen Kunden“ im Schritt Redaktion mit Hinweis auf den Wert der Firmenvorlage je Feld, eigenem Firmenlogo und Häkchen „kein Vertraulichkeitsvermerk“ bzw. „kein Firmenlogo“ (nur diese beiden lassen sich je Kunde bewusst leeren); Änderungsbericht kompakt (ohne Deckblatt und Inhaltsverzeichnis, Kapitel ohne Seitenumbruch, Kopf- und Fußzeile auf jeder Seite); **Excel-Export** X1 umgesetzt: auf Wunsch `IT-Dokumentation_*.xlsx` aus demselben Dokumentmodell (also mit Redaktion), direkt mit DocumentFormat.OpenXml (kein neues Paket), Blatt „Inhalt“, gleiche Tabellen aller Geräte zusammengeführt (Spalte „Abschnitt“, Eigenschaften je Gerät als eine Zeile), Zahlen und Datumswerte nur spaltenweise eindeutig (Kennungen wie Seriennummer, Build, Adresse bleiben Text), nie Formeln, eine vorhandene Datei wird bei jedem Neuerzeugen mitgeschrieben (vor Word; bei unlesbarer Redaktion des Laufs nie ungeschwärzt); X2 umgesetzt: Änderungsbericht auf Wunsch auch als `Aenderungen_*.xlsx` (Blätter Grundlage, Änderungen als eine filterbare Liste, geänderte Konfigurationszeilen; Häkchen vor „Vergleichen“, `itdoku-cli compare --excel ja`); **Kleine Reste** umgesetzt: abgewählte Geräte mit Name, Art, NetBIOS-Name und MAC aus der Suche in `targets.json` (markiert, nach der Suche nie abgefragt), im Kapitel „Abgefragte Geräte“ als eigene Liste „Gefunden, aber nicht abgefragt“ (Adresse, Name, Art), in der Redaktion gekennzeichnet am Ende der Liste; eine gemeinsame Kürzregel `TextLimit` (trennt kein Zeichenpaar) für Geräte- und Meldungstexte in Collectors, Transport und Bericht (eigene Regeln bleiben für Excel-Zellen, Karte und Kartenbeschriftung); weitere Hersteller nach Bedarf | Fertiges Kundenprodukt |

Bei jeder Etappe prüfe ich zusätzlich, ob für die Dokumentation Wichtiges fehlt, und schlage es vor.

## 11. Datenblatt (für Kunden und Kollegen)

Liegt als `docs/Datenblatt.md` im Repository, wächst mit jeder Etappe und wird als PDF erzeugt. Inhalt:
- Zweck und Funktionsweise in einem Absatz; agentenlos, nur lesend, offline.
- Was gelesen wird (je Bereich) und was **nicht** (keine Inhalte von Dateien/Postfächern/Datenbanken, keine Kennwörter).
- Wie „nur lesen“ technisch sichergestellt ist; Audit-Log als Nachweis.
- Netzwerk: benötigte Ports und Protokolle, Verbindungen nur in freigegebene Bereiche, kein Internet.
- Benötigte Konten und Rechte je System (Tabelle aus Abschnitt 6) mit Anleitung zum Anlegen.
- Datenablage, Verschlüsselung, Löschung; Hinweis für SOC/EDR (Port-Checks, LDAP/WinRM-Abfragen).
- Signatur/Prüfsummen des Pakets und Vorlage für eine AppLocker-Herausgeber-Regel.

## 12. Testen ohne Kundenhardware

- **Redfish:** öffentliche DMTF-Beispielserver (`Redfish-Publications/mockups`, BSD-3) als Testdaten hinter dem eigenen HTTPS-Testserver. DMTF veröffentlicht keine Mitschnitte echter Hersteller-BMCs; Herstellerfelder werden nach Dokumentation nachgebaut, bis Mitschnitte (anonymisiert) aus echten Läufen vorliegen.
- **SNMP:** `snmpsim` mit aufgezeichneten Walks (Mitschnitt-Funktion, anonymisiert).
- **Fixtures:** anonymisierte Rohdaten als Testdaten; Golden-Master-Tests für Normalisierung und Dokumentmodell.
- **Read-only mit Gegenprobe:** SafeHttp lehnt `POST` ab *und* lässt `GET` durch; AST-Prüfung findet ein absichtlich eingebautes `Set-Item` in einem Testskript; Zielbereich-Sperre blockiert eine öffentliche IP *und* lässt eine freigegebene durch.
- Simulatoren nur in der Entwicklung, nicht im ausgelieferten Paket.
- **Echte Läufe:** zuerst in einer eigenen Testumgebung, dann beim ersten Kunden.

## 13. Bewusst nicht im Umfang / offene Fragen

Nicht im Umfang:
- Agenten auf Zielsystemen; schreibende Aktionen jeder Art.
- Internet-Abfragen (Garantie-Portale, Entra ID/M365, Cloud-Controller).

Offen:
1. **Cloud-verwaltete Geräte** (Meraki, Aruba Central, UniFi Site Manager, Sophos Central): dauerhaft ausschließen oder später als ausdrücklich einzuschaltendes Zusatzmodul mit eigener Kundenfreigabe?
2. ~~**Firmenvorlage**~~ erledigt in Etappe 6: festes Design mit `firma.json` statt .dotx (V1, V2).
3. **Code-Signing-Zertifikat:** Beschaffung anstoßen (blockiert die Entwicklung nicht).
4. ~~**.NET 10 SDK**~~ erledigt: auf dem Entwicklungsrechner installiert.
5. **OPNsense** (zurückgestellt in 5a): Die klassischen Firewall-Regeln (Oberfläche „Firewall > Rules“) liefert die API nicht, nur die neueren Automation-Regeln. Wege: Konfiguration über `GET /api/core/backup/download` lesen (enthält Geheimnisse, müsste vor dem Speichern gefiltert werden) oder warten, bis die Regeln über die API lesbar sind. Entscheidung offen.
6. **Firewalls mit Mandanten**: FortiGate mit mehreren VDOMs, PAN-OS mit mehreren vsys und Panorama, FortiManager. 5a liest nur die Verwaltungs-VDOM bzw. vsys1.
7. **Firewall-Schlüssel an eine Adresse binden**: Zertifikate werden seit 5b Teil 0 nach dem ersten Kontakt geprüft (alle HTTPS-Zugriffe, je Kunde, „Vergessen“ in Oberfläche und CLI). Offen bleibt, einen API-Schlüssel an eine Adresse statt an eine Plattform zu binden (heute wird er an jeder eingetragenen Firewall der Plattform versucht).
8. **Sophos, Lücken von 5a Teil 3**: Modell, Seriennummer, Firmware, Lizenz und HA-Zustand (keine freigegebene Entity; `HAConfigure` enthält die Passphrase), Trefferzähler, Regelgruppen (`FirewallRuleGroup`), IKE-Version (IPsec-Richtlinie `VPNProfile`), Ausnahmen der Gerätedienste (`LocalServiceACL`), IPv6-Adressen der Schnittstellen. Antwortformate nach den Beispielen der Sophos-API-Referenz (SFOS 20) und dem Sophos-SDK nachgebaut, ungeprüft an echten Geräten: ob eine Leerliste als „Any“ geliefert wird oder fehlt, ob die Regeln in Prüfreihenfolge kommen, ob die eingebaute WAN-Zone ihre Gerätedienste liefert, die Antwort auf fehlende Rechte (vermutlich Status 599) und ob ein Profil nur mit Leserechten die API überhaupt nutzen darf. „User“ liefert alle Benutzer mit personenbezogenen Daten; der Leser verwirft alles außer Anmeldename und Profil der Administratoren, die Tests prüfen das.
9. **PAN-OS, Lücken von 5a Teil 2**: Routen unter `logical-router` („Advanced Routing“ ab 10.2), VPN-Status (bräuchte `show vpn …`), Verwaltung über WAN (bräuchte den Zweig der Verwaltungsprofile und eine Regel, welche Schnittstelle „außen“ ist), Weiterleitungsprofile und Syslog-Profile einzelner vsys, IPv6-Adressen, HIP-/Gerätekriterien in Regeln. Ungeprüft an echten Geräten: Antwort auf nicht konfigurierte Zweige (Code 7 oder „No such node“), Standardwerte von Regel-Aktion und IKE-Version, Antwort einer Leserolle ohne Recht (403 oder Code 16), ob `action=show` per Panorama-Template verteilte Einstellungen enthält. Für XML-Antworten (PAN-OS, Sophos) ein kleineres Größenlimit als 32 MB prüfen. Jeder weitere Zweig oder Befehl erweitert die Freigabeliste der Transport-Schicht.
10. **QNAP** (zurückgestellt in 5c.4): QTS/QuTS hero haben keine getrennte Lese-API; die Oberfläche spricht CGIs (`/cgi-bin/…`), in denen Lesen und Schreiben über Parameter gemischt sind, mit wiederholten Sicherheitslücken. Eine Freigabeliste müsste jede CGI mit allen Parametern festlegen, ohne Herstellerdokumentation. Bis dahin liest ITDoku QNAP nur über SNMP (Etappe 3b). Offen: ob QNAP eine dokumentierte Lese-API anbietet (z. B. für QuTScloud oder QuTS hero) oder SSH mit festen Befehlen (wie 4c) der bessere Weg ist.
11. **Synology, Lücken von 5c.4**: Rechte der freigegebenen Ordner und Gruppenmitglieder (Methodennamen nicht belegt), Lesen mit delegierter Verwaltung statt administrators, Konten mit 2FA, DSM 6.2; am echten NAS zu prüfen: ob DSM die Anmeldung mit Parametern teils in der Adresse, teils im Formular annimmt, ob die SYNO.Core-Aufrufe ohne `session=` antworten und welche Werte `expired` bei Benutzern mit Ablaufdatum hat. Dazu: gemeinsamer Helfer für den Dedup-Schluss der Speicher-API-Leser (heute dreimal gleich). Alles nur nach Antworten eines echten NAS.
12. **Veeam-Konfigurationssicherung per PowerShell**: `VBRConfigurationBackupJob` nennt laut Veeam-Referenz (geprüft für 13.2) weder Zeitpunkt noch Ergebnis des letzten Laufs, ein Cmdlet für deren Sitzungen ist nicht dokumentiert. Zeitpunkt und Befundregel „Konfigurationssicherung zu alt“ gibt es deshalb nur über die REST-API; `lastResult` im Skript bleibt vermutlich leer. Offen: an einem echten VBR-Server prüfen, ob `Get-VBRBackupSession` die Sitzungen der Konfigurationssicherung liefert.
