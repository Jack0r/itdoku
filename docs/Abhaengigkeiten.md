# Abhängigkeiten und Lizenzen

Alle Versionen zentral in `Directory.Packages.props`, festgenagelt per `packages.lock.json`.

| Paket | Version | Lizenz | Zweck |
|---|---|---|---|
| Microsoft.PowerShell.SDK | 7.6.10 | MIT | Eingebettetes PowerShell (Remote-Runspaces, CIM); Linie 7.6 = .NET 10, 7.7 braucht .NET 11 |
| Lextm.SharpSnmpLib | 12.5.8 | MIT | SNMP v1/v2c/v3 (SHA-2, AES-256 vorhanden, per Test geprüft) |
| SSH.NET | 2026.0.1 | MIT | SSH zu Linux, Netzwerkgeräten, Storage |
| System.DirectoryServices.Protocols | 10.0.15 | MIT | LDAP zu Domänencontrollern (SafeLdap); kam schon über Microsoft.PowerShell.SDK mit, jetzt direkt deklariert |
| DocumentFormat.OpenXml | 3.5.1 | MIT | Word-Dokument und Excel-Tabellen ohne installiertes Office; RVTools-Exporte (xlsx) lesen |
| CommunityToolkit.Mvvm | 8.4.2 | MIT | WPF-Oberfläche (MVVM) |
| PresentationFramework.Fluent (Teil der WPF-Laufzeit, kein NuGet-Paket) | 10.0 | MIT | Fluent-Dunkelthema als Grundlage des Leitstand-Designs; liegt im Paket wie die übrige Laufzeit |
| xunit.v3 | 4.0.3 | Apache-2.0 | Tests (nur Entwicklung) |

Eingebaute Daten (im ausgelieferten Paket):

| Daten | Quelle | Lizenz | Zweck |
|---|---|---|---|
| Herstellerliste für MAC-Adressen `src/ItDoku.Core/Net/mac-vendors.tsv` | IEEE Registration Authority, öffentliche Listen MA-L, MA-M, MA-S und IAB (standards-oui.ieee.org); daraus nur Präfix und Firmenname, Stand in der Kopfzeile; erneuern mit `build/update-oui.ps1` (nur Entwicklungsrechner) | keine Lizenzangabe der IEEE; öffentlich und frei abrufbar, in vielen Werkzeugen mitgeliefert (z. B. Wireshark, nmap) | Hersteller der Netzwerkkarte in Geräteliste und Dokument; nur aus der Programmdatei gelesen, kein Download beim Kunden |

Testdaten (nur im Testprojekt, nicht im ausgelieferten Paket):

| Daten | Quelle | Lizenz | Zweck |
|---|---|---|---|
| Redfish-Beispielserver `public-localstorage`, `public-rackmount1` (Ausschnitte) | DMTF, github.com/DMTF/Redfish-Publications (`mockups/`) | BSD-3-Clause, Hinweis in `tests/ItDoku.Tests/Fixtures/Redfish/LICENSE.md` und in jeder Datei (`@Redfish.Copyright`) | Antworten eines BMC für die Redfish-Tests |
| vSphere-Antworten `Fixtures/Vsphere/vcenter` und `/esxi` | einmal aufgenommen vom Simulator vcsim aus govmomi (github.com/vmware/govmomi), Standardinventar als vCenter und als ESXi, dazu eine Notiz und zwei Snapshots mit Präfix „ZZZ QA“; der Simulator selbst liegt nicht im Repository | Apache-2.0 (vcsim); die Antworten beschreiben eine erfundene Umgebung (DC0, DC0_C0_H0 …), Sitzungs-Cookie anonymisiert | Antworten von vCenter und ESXi für die vSphere-Tests (`VsphereTests`, neu aufnehmen mit `Record_fixtures_from_vcsim`) |

Bewusst nicht verwendet:
- **PDFsharp/MigraDoc ab 6.5.0** (AGPL-3.0). PDF-Erzeugung wird gesondert gelöst.
- **QuestPDF** (kommerzielle Lizenz ab Umsatzgrenze).
