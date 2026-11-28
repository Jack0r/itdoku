# ITDoku – Datenblatt

Stand: Etappe 1c (Failover-Cluster, Veeam), November 2026. Das Datenblatt wächst mit jeder Etappe; was noch nicht umgesetzt ist, ist als *geplant* gekennzeichnet.

## Zweck in einem Absatz

ITDoku liest die Konfiguration einer IT-Umgebung aus und erstellt daraus eine Dokumentation (Word und HTML, PDF über Word). Das Programm läuft portabel, ohne Installation, auf einem Rechner im Kundennetz (in der Regel dem Jump-Host). Es installiert **keine Agenten** auf den Zielsystemen, **liest nur** und **speichert die Ergebnisse ausschließlich lokal** im gewählten Ausgabeordner. Es baut keine Verbindungen ins Internet auf.

## Was gelesen wird

| Bereich | Stand | Inhalt |
|---|---|---|
| Windows (Basis) | **umgesetzt** | Betriebssystem und Build, Hardware-Eckdaten, Datenträger, Netzwerkkonfiguration, installierte Updates und Updatequelle (WSUS-Richtlinie), Dienste, Freigaben (Name und Pfad), lokale Administratoren, installierte Software (aus der Registry), Serverrollen, Virenschutz (Defender), Firewall-Profile, ausstehender Neustart |
| Windows (Etappe 1a) | **umgesetzt** | Geplante Aufgaben (ohne die von Windows selbst; mit Konto, Programm, Aufrufparametern und Beschreibung), Zertifikate der Computerspeicher „Eigene Zertifikate“, „Webhosting“ und „Remotedesktop“ mit Ablaufdatum (nur öffentliche Zertifikatsdaten, keine privaten Schlüssel; höchstens 500 je Speicher), Fehler und kritische Ereignisse der letzten 7 Tage aus den Protokollen System und Anwendung (gruppiert nach Quelle und ID, die 50 häufigsten Gruppen mit ihrer jüngsten Meldung), BitLocker-Status, SMB-Server-Einstellungen, ausdrücklich gesetzte TLS/SSL-Einstellungen, Remotedesktop (an/aus, NLA, Port, Gruppenrichtlinie) |
| Serverrollen im Detail | **umgesetzt** | DNS-Zonen und Weiterleitungen, SQL-Server-Instanzen mit Version, Zertifizierungsstelle (Name, Typ), WSUS (Inhaltsordner, Port, Datenbank); jeweils nur, wenn der Dienst der Rolle vorhanden ist. DHCP und IIS: *geplant* (über PowerShell-Remoting) |
| Hyper-V | **umgesetzt** | Hostpfade, virtuelle Switches, VMs mit Zustand, Generation, vCPU, RAM, Datenträgerpfaden, eingelegten ISO-Dateien, Switch/VLAN, Integrationsdienst „Heartbeat“, VM-Notizen, Checkpoints (auch Recovery-Checkpoints von Sicherungsprogrammen) mit Alter |
| Active Directory (Etappe 1b) | **umgesetzt** | Nur über LDAP, je erkanntem Domänencontroller. Gesamtstruktur: Funktionsebene, Schema-Version, FSMO-Rollen, Domänen, DCs (Standort, globaler Katalog, RODC), Standorte, Subnetze, Standortverknüpfungen, AD-Papierkorb, LAPS-Schema. Je DC: eingehende Replikationspartner mit letzter erfolgreicher Replikation und Fehlern. Domäne: Funktionsebene, FSMO-Rollen, Alter des krbtgt-Kennworts, Kennwortrichtlinie und feingranulare Kennwortrichtlinien, Vertrauensstellungen, Organisationseinheiten mit GPO-Verknüpfungen, Gruppenrichtlinienobjekte (ohne deren Einstellungen), privilegierte Gruppen mit effektiven Mitgliedern (verschachtelt und über die primäre Gruppe), Benutzer- und Computerstatistik, Namenslisten inaktiver Konten (90 Tage) und von Konten, deren Kennwort nie abläuft, LAPS-Abdeckung (nur ob eine Ablaufzeit gesetzt ist), Hinweis auf Entra Connect (Dienstkonten, keine Cloudabfrage). Domänen- und Gesamtstrukturdaten werden je Lauf nur einmal gelesen |
| Failover-Cluster (Etappe 1c) | **umgesetzt** | Über CIM (`root\MSCluster`) auf jedem erreichbaren Knoten erkannt, je Lauf einmal je Cluster gelesen (fällt der erste Knoten aus, liest der nächste). Name, Funktionsebene, Quorum und Zeuge, dynamisches Quorum, Storage Spaces Direct, Knoten mit Zustand und Stimme, Rollen mit Typ, Besitzerknoten und Zustand, fehlgeschlagene Ressourcen, Clusterdatenträger und CSVs mit Größe, freiem Platz und Besitzer, Clusternetzwerke mit Aufgabe und Adressbereich. Hinweise: nicht aktive Knoten, Rollen nicht online, Volumes mit weniger als 10 % frei. Private Ressourceneigenschaften (z. B. Zugangsdaten eines Cloud-Zeugen) werden nie abgefragt |
| Veeam Backup & Replication (Etappe 1c) | **umgesetzt** | Zuerst über das PowerShell-Modul per Remoting auf dem VBR-Server (v11/v12; Kerberos, kein Kennwort auf der Leitung), nur wenn das nicht geht über die REST-API (ab v12, Port 9419; braucht ein Kennwortprofil; v13 nur über REST). Typnamen (z. B. von Proxies und verwalteten Servern) erscheinen so, wie der jeweilige Weg sie liefert, und können sich zwischen REST und PowerShell unterscheiden; die letzte erfolgreiche Konfigurationssicherung liefert nur REST, das letzte Ergebnis nur PowerShell. Server und Version, Lizenz (Edition, Laufzeit, Instanzen), Jobs mit Typ, Zeitplan, Aufbewahrung, Ziel, letztem Ergebnis sowie letztem und nächstem Lauf, Repositories mit Kapazität, freiem Platz und Unveränderbarkeit, Proxies, verwaltete Server mit Erreichbarkeit, Konfigurations-Backup (aktiv, Ziel, letzte Sicherung, Verschlüsselung). Hinweise: fehlgeschlagene, mit Warnung beendete oder deaktivierte Jobs, Repositories mit weniger als 10 % frei, kein unveränderbares Repository, Konfigurations-Backup aus oder unverschlüsselt. Gelesen wird nur ein festes Feldverzeichnis; keine Zugangsdaten, keine Verschlüsselungskennwörter. Personenbezogen sein können „Lizenziert für“ sowie Beschreibungen (Veeam trägt dort oft „Created by DOMÄNE\Benutzer“ ein) |
| Server-Hardware (Redfish: Dell, HPE, Fujitsu, Lenovo …), VMware, Proxmox | geplant (Etappe 2) | |
| Netzwerk (SNMP), USV, Netzwerkkarte | geplant (Etappe 3) | |
| Linux, Switch-CLI, Storage-CLI (SSH) | geplant (Etappe 4) | |
| Firewalls, WLAN-Controller, Storage-APIs | geplant (Etappe 5) | |

**Nicht gelesen werden:** Inhalte von Dateien, Freigaben, Postfächern oder Datenbanken; gespeicherte Kennwörter, Kennwort-Hashes und private Schlüssel. Die Registry-Stellen, an denen Windows solche Geheimnisse ablegt (`SECURITY`, `SAM`, SNMP-Community-Namen, Autologon-Kennwort `DefaultPassword`), sperrt die Transport-Schicht. Im Active Directory sind alle Attribute mit Geheimnissen gesperrt, auch als Suchkriterium: Kennwort-Hashes und -Verläufe, LAPS-Kennwörter (alt und Windows LAPS, auch verschlüsselt), BitLocker-Wiederherstellungsschlüssel und TPM-Besitzerdaten, Kennwörter gruppenverwalteter Dienstkonten samt KDS-Stammschlüssel, Schlüssel für Windows Hello (`msDS-KeyCredentialLink`), Zertifikats-Roaming/DPAPI sowie LSA- und Vertrauensstellungs-Geheimnisse. Wo Gerätekonfigurationen als Text übernommen werden (ab Etappe 3), werden Geheimnisse darin maskiert.

**Unverändert übernommene Freitexte – bitte beachten:** Aufrufparameter und Beschreibungen geplanter Aufgaben, Ereignismeldungen, Hyper-V-VM-Notizen sowie Beschreibungen von Veeam-Jobs und -Servern werden **ohne Maskierung und ohne Kürzung** in Rohdaten und Dokument übernommen (bewusste Entscheidung: eine Maskierung erkennt nie alle Schreibweisen und würde falsche Sicherheit vermitteln). Diese Texte können Kennwörter (z. B. `-Password …` in einem Aufgabenaufruf), Benutzer- und Rechnernamen oder andere personenbezogene Daten enthalten. Das Dokument kennzeichnet die betroffenen Abschnitte; vor der Weitergabe von Dokument oder Rohdaten diese Stellen prüfen.

**Personenbezogene Daten aus Active Directory:** Benutzer werden überwiegend als Zahlen ausgewertet. Mit Namen (Konto, Anzeigename, letzte Anmeldung) erscheinen: Mitglieder privilegierter Gruppen, aktivierte Konten ohne Anmeldung seit 90 Tagen und aktivierte Konten, deren Kennwort nie abläuft (bewusste Entscheidung, damit die Doku Handlungsbedarf zeigt). Eine vollständige Benutzerliste wird weder gespeichert noch ausgegeben. Das Dokument weist an diesen Stellen darauf hin.

## Wie „nur lesen“ sichergestellt ist

Alle Zugriffe laufen über eine zentrale Transport-Schicht, die verändernde Aktionen blockiert, **bevor** etwas gesendet wird. Ein automatischer Architekturtest stellt sicher, dass kein Programmteil daran vorbei auf das Netzwerk zugreift.

| Zugriff | Erzwungen |
|---|---|
| HTTP/REST | nur `GET`/`HEAD`; Ausnahmen nur für die Anmeldung (bei Veeam `POST /api/oauth2/token`), das Abmelden (bei Veeam `POST /api/oauth2/logout`, damit kein gültiges Token zurückbleibt) und das Schließen genau der eigenen Sitzung; keine Methoden-Override-Header; Zugangsdaten und Anfragen mit Inhalt nur über HTTPS. Zertifikate ohne gültige Kette (bei Veeam üblich: selbstsigniert) werden angenommen, ihr Fingerabdruck steht im Audit-Log. **Restrisiko Veeam-REST:** Da das Zertifikat nicht geprüft wird, ginge das Kennwort im REST-Rückfall auch an einen fremden Dienst, der im Zielbereich auf Port 9419 lauscht. Deshalb nutzt ITDoku REST nur, wenn PowerShell-Remoting (Kerberos) nicht geht; für Veeam am besten ein eigenes Konto nur mit „Backup Viewer“ verwenden |
| WMI/CIM | über DCOM verschlüsselt (Packet Privacy), über WinRM mit Kerberos/Negotiate ohnehin; nur `SELECT`-Abfragen; Methodenaufrufe nur lesend (Registry lesen, nur `HKEY_LOCAL_MACHINE`, ohne die Geheimnis-Stellen oben); alle Klassen des MSI-Providers (z. B. `Win32_Product`, dessen Abfrage eine MSI-Reparatur auslösen kann) und die CIM-Basisklassen sind gesperrt. Gesperrte Versuche stehen als „blockiert“ im Audit-Log. Liste der abgefragten Namespaces und Registry-Pfade: siehe unten |
| PowerShell-Remoting | nur mitgelieferte, im Paket eingebettete Skripte; jedes Skript wird vor der Ausführung geprüft (nur lesende Befehle, keine dynamischen Aufrufe, keine Dateiausgabe, kein aus Text gebauter Code, keine Methodenaufrufe per Name, keine Zuweisung an Eigenschaften fremder Objekte, keine Befehle mit eigenem Netzverkehr wie `Test-NetConnection`). Methoden werden über eine Sperrliste von Namen geprüft (z. B. `Start*`, `Delete*`), nicht über eine Positivliste. Bisher ein Skript: `Veeam.ps1` (`Get-VBR*`, `Import-Module` für das Veeam-Modul, `Get-Command`, `Get-ItemProperty`/`Get-Item`/`Test-Path`/`Join-Path` für die Version; kein `Connect-VBRServer`, es läuft direkt auf dem VBR-Server). Endpunkt `Microsoft.PowerShell` (Windows PowerShell 5.1), Port 5985 |
| LDAP (Active Directory) | nur Suchen; Schreiben, Löschen, Umbenennen und erweiterte Operationen kennt die Schicht nicht. Jede Suche nennt ihre Attribute einzeln (kein `*`, keine OID-Schreibweise, keine Optionen wie `;binary`); der Suchfilter wird zerlegt und gegen dieselbe Sperrliste geprüft, damit kein Geheimnis über Ja/Nein-Antworten erraten werden kann. Verbindung nur zum genannten DC auf Port 389 (Name nur per A/AAAA-Eintrag, kein DC-Locator). Vor der Anmeldung prüft eine anonyme Abfrage des RootDSE (nur die Fähigkeitenliste), ob das Ziel ein AD-Domänencontroller ist; sonst wird keine Anmeldung versucht. Anmeldung per Kerberos/Negotiate mit Signierung und Verschlüsselung, nie im Klartext; ist das Ziel als IP-Adresse eingegeben oder fehlt der SPN, fällt Windows auf NTLM zurück (im Sicherheitsprotokoll des DC sichtbar, ein abgelehntes Kennwort zählt dann je Versuch als Fehlanmeldung); Verweise auf andere Server (Referrals) werden nicht verfolgt. Gesperrte Versuche stehen als „blockiert“ im Audit-Log |
| SNMP | nur GET/GETNEXT/GETBULK; die Schicht kennt kein SET. SNMPv3 mit SHA-2 und AES-256 |
| SSH | nur Befehle aus einer festen Freigabeliste je Gerätetyp; keine Sonderzeichen, keine Platzhalter |

**Schutz vor Kontosperren:** Wird eine Anmeldung abgelehnt (falsches Kennwort, Konto gesperrt oder abgelaufen), verwendet ITDoku dieses Zugangsprofil für den Rest des Laufs nicht mehr. Ein noch nicht bestätigtes Profil wird nie gleichzeitig an mehreren Systemen ausprobiert. „Zugriff verweigert“ ist nicht eindeutig: Es kann ein Konto ohne Rechte auf diesem System sein, bei NTLM/DCOM aber auch ein falsches Kennwort. Deshalb gilt: Vor der ersten erfolgreichen Anmeldung sperrt es das Profil sofort. Danach scheitert bei einem Domänenkonto zunächst nur dieses eine System; nach drei solchen Fehlern in Folge ohne Erfolg dazwischen wird das Profil ebenfalls gesperrt. Lokale Konten sperren immer sofort. Eine Anmeldung am eigenen Rechner gilt nicht als Bestätigung.

**Nachweis:** Jeder Lauf schreibt ein Audit-Log (`audit.jsonl`) mit Ziel, Protokoll, Abfrage bzw. gelesenem Registry-Pfad, Ergebnis und tatsächlich verbundener IP-Adresse; ohne Kennwörter und ohne Token.

### Abgefragte WMI-Namespaces und Registry-Pfade (Windows)

| Quelle | Inhalt |
|---|---|
| `root`, `root\virtualization` und weitere Eltern-Namespaces | nur `__NAMESPACE`: prüft, ob es einen Namespace gibt (Hyper-V, BitLocker, SMB), bevor er abgefragt wird |
| `root\default` | nur `StdRegProv` (Registry lesen, siehe letzte Zeile) |
| `root\cimv2` | Betriebssystem, Hardware, Datenträger, Netzwerk, Updates, Dienste, Freigaben, Gruppen, Serverrollen, Ereignisprotokoll (`Win32_NTLogEvent`, nur Fehler, 7 Tage; Meldungstext nur für die aufgeführten Gruppen) |
| `root\StandardCimv2`, `root\Microsoft\Windows\Defender`, `root\SecurityCenter2` | Firewall-Profile, Defender-Status, Virenschutz (Client-Windows) |
| `root\Microsoft\Windows\TaskScheduler` | geplante Aufgaben |
| `root\Microsoft\Windows\SMB` | SMB-Server-Konfiguration |
| `root\CIMV2\Security\MicrosoftVolumeEncryption` | BitLocker-Status (benötigt Administratorrechte, sonst Hinweis) |
| `root\MicrosoftDNS` | DNS-Zonen (nur wenn der DNS-Server-Dienst vorhanden ist) |
| `root\virtualization\v2` | Hyper-V (nur wenn vorhanden) |
| `root\MSCluster` | Failover-Cluster (nur wenn vorhanden): `MSCluster_Cluster`, `_Node`, `_ResourceGroup`, `_Resource` (nur Name, Typ, Zustand, Besitzer), `_ClusterSharedVolume`, `_DiskPartition`, `_Network` |
| Registry (lesend, über `StdRegProv`) | Uninstall-Schlüssel (Software), Neustart-Kennzeichen, `SystemCertificates` (Zertifikate), `SCHANNEL\Protocols` (TLS), `Terminal Server` (RDP), `Policies\Microsoft\Windows NT\Terminal Services` (RDP-Gruppenrichtlinie), `Policies\Microsoft\Windows\WindowsUpdate` (WSUS), `Microsoft SQL Server`, `CertSvc\Configuration`, `Update Services\Server\Setup` |

## Netzwerk

- **Zielbereich-Sperre:** Verbindungen nur zu Adressen in den eingegebenen Bereichen, geprüft beim Verbindungsaufbau gegen die tatsächlich verbundene Adresse. Öffentliche Adressen sind gesperrt, solange sie nicht ausdrücklich freigegeben werden.
- **Kein Internet:** kein Proxy (auch kein System-Proxy), keine Weiterleitungen, keine Telemetrie, kein Update-Check, kein Nachladen von Zertifikaten oder Sperrlisten. Dokumente enthalten keine externen Verweise.
- **Suche (Discovery):** Ping und TCP-Verbindungsversuche auf die Ports 22, 80, 88, 135, 389, 443, 445, 902, 5985, 5986, 8006, 9392, 9419; Lesen des SSH-Banners und der öffentlichen Redfish-Startseite. Ratenbegrenzt und abschaltbar (nur eingegebene Ziele abfragen). Systeme mit offenen Ports 88 (Kerberos) und 389 (LDAP) gelten als Domänencontroller. Systeme mit offenem Port 9419 (Veeam-REST-API) oder 9392 (Veeam-Konsole) gelten als Veeam-Server. Bei abgeschalteter Suche sind die Ports eingegebener Ziele unbekannt; dann werden AD und Veeam nicht abgefragt.
- **Abfrage:** WinRM (5985/5986) mit Rückfall auf DCOM/RPC (135 und dynamische Ports); LDAP 389 zu Domänencontrollern; PowerShell-Remoting (5985) und als Rückfall HTTPS 9419 zu Veeam-Servern; weitere Protokolle je Etappe (HTTPS 443, SNMP 161/UDP, SSH 22).
- **Restrisiko DNS:** Bei WinRM, DCOM und LDAP löst Windows den Namen selbst auf. ITDoku prüft unmittelbar davor, dass jede Adresse des Namens im Zielbereich liegt; eine DNS-Änderung genau dazwischen ist nicht auszuschließen. Zielnamen müssen schlichte Rechnernamen oder IP-Adressen sein (keine Leerzeichen, Klammern, Ports oder Serverlisten), damit Windows nicht zu einem anderen als dem geprüften Server verbindet; Namen aus der Rückwärtsauflösung werden ebenso geprüft.

**Hinweise für die Netzwerkfreigabe**

- **Namensauflösung:** Namen werden über die DNS-Server des Jump-Hosts aufgelöst. Rückwärtsauflösung (PTR) fragt ITDoku nur bei DNS-Servern mit privater Adresse an. Leitet der interne DNS-Server unbekannte Namen ins Internet weiter, kann ein Name aus der Eingabe oder aus Gerätedaten dort als Anfrage erscheinen. Verbindungen entstehen dadurch nicht, weil jede Verbindung erst nach der Bereichsprüfung aufgebaut wird.
- **IPv6 mit NAT64:** Private IPv6-Bereiche (ULA, `fc00::/7`) gelten als intern. Nutzt der Kunde ein NAT64-Präfix aus diesem Bereich, wären darüber auch öffentliche IPv4-Ziele erreichbar. Solche Präfixe deshalb nicht als Zielbereich eingeben.

## Konten und Rechte

| System | Empfohlenes Konto |
|---|---|
| Windows | Angemeldetes Domänenkonto (Kerberos) oder ein eingegebenes Konto. Dienste, Software und lokale Administratoren lassen sich remote meist nur mit lokalen Administratorrechten lesen. |
| Active Directory | Nur Domänenkonten (`DOMÄNE\Name` oder `name@domäne`); lokale Profile werden an Domänencontrollern nicht versucht. Jedes Domänenkonto liest das meiste. Feingranulare Kennwortrichtlinien sind ohne Domänen-Admin-Rechte meist nicht sichtbar (das Dokument weist darauf hin); dafür reicht auch ein Konto mit delegiertem Leserecht auf den „Password Settings Container“. |
| iDRAC / iLO / iRMC / XCC | eigener Benutzer mit Rolle „Read Only“ (iLO: nur „Login“) – ab Etappe 2 |
| vSphere | Rolle „Read-only“ auf vCenter-Ebene – ab Etappe 2 |
| Proxmox | API-Token mit `PVEAuditor` – ab Etappe 2 |
| Veeam | PowerShell-Remoting (zuerst): Remoting-Recht auf dem VBR-Server (Mitglied von „Remote Management Users“ oder Administrator) und die Veeam-Rolle „Backup Viewer“; das angemeldete Domänenkonto genügt. REST-Rückfall: eingegebenes Konto mit „Backup Viewer“ (Kennwortprofil; die API kennt kein Kerberos). Lehnt Veeam ein Konto ab, das sich im selben Lauf schon angemeldet hat, wird es nicht gesperrt („keine Rechte hier“). Steht ein Profil „angemeldetes Konto“ vor einem Kennwortprofil und scheitert Remoting, wird das Kennwortprofil an diesem Server nicht mehr versucht: Soll REST genutzt werden, das Kennwortprofil zuerst eintragen. Ob „Backup Viewer“ über die REST-API alle Teile lesen darf (insbesondere das Konfigurations-Backup), ist noch nicht an einem echten Server geprüft; fehlende Teile zeigt das Dokument als „nicht gelesen“. |
| Failover-Cluster | wie Windows; Lesen von `root\MSCluster` verlangt in der Regel lokale Administratorrechte auf dem Knoten. |
| Netzwerk | SNMPv3 authPriv mit Lese-View; SSH-Benutzer mit Read-only-Rolle – ab Etappe 3/4 |

Kennwörter werden nur im Arbeitsspeicher gehalten, nie gespeichert und nie protokolliert.

## Daten, Ablage, Löschung

- Ausgabe in einen Laufordner `<Ausgabe>/<Kunde>/<Datum_Uhrzeit>` mit Rohdaten (JSON), Audit-Log, Lauf-Protokoll und Dokumenten.
- Empfehlung: Ausgabeordner auf einem verschlüsselten Wechseldatenträger. Die Vorabprüfung warnt, wenn der Ordner auf einer lokalen Festplatte liegt.
- **Keine Spuren auf dem Jump-Host:** Temporäre Dateien des eingebetteten PowerShell landen im Programmordner (`_work`), nicht im Benutzerprofil. Ein automatischer Test belegt das für die Kommandozeilen-Version.
- Nach dem Einsatz: Programm- und Ausgabeordner vom Jump-Host entfernen.

## Hinweise für SOC / EDR

Ein Lauf erzeugt Port-Prüfungen im Zielbereich (wie ein leichter Netzwerkscan, auch auf 88 und 389), WinRM- bzw. DCOM-Verbindungen und WMI-Abfragen sowie LDAP-Abfragen an Domänencontroller. Die LDAP-Abfragen ähneln einer AD-Bestandsaufnahme (Aufzählung von Gruppen, privilegierten Mitgliedern, Vertrauensstellungen, Gruppenrichtlinien) und können von Werkzeugen wie Defender for Identity als „Reconnaissance“ gemeldet werden. Bei Veeam-Servern startet ITDoku per PowerShell-Remoting ein Skript auf dem VBR-Server oder meldet sich (Rückfall) an der REST-API an. Beides hinterlässt auf dem VBR-Server Einträge in den Veeam-Protokollen (Anmeldung, Sitzung, abgefragte Objekte) und im Windows-Ereignisprotokoll; ITDoku löscht sie nicht (nur lesen). Mit aktiviertem Script Block Logging (Ereignis 4104) zeichnen die Zielsysteme die ausgeführten Skripte auf; die Skripte enthalten keine Kennwörter. Läufe bitte vorher beim Betrieb ankündigen.

## Paket und Integrität

- Ein Ordner, ohne Installation, ohne Adminrechte; .NET und PowerShell sind enthalten (rund 200 MB).
- `SHA256SUMS.txt` im Paket enthält die Prüfsummen aller Dateien.
- Signatur: *geplant*, sobald ein Code-Signing-Zertifikat vorhanden ist. Bis dahin ist das Paket unsigniert; bei Kunden mit AppLocker/WDAC meldet die Vorabprüfung das, eine Vorlage für eine Herausgeber-Regel folgt mit der Signatur.

## Was nicht getestet ist (Stand Etappe 1c)

Auf dem Entwicklungsrechner (ohne Domäne, ohne Server) geprüft: CIM gegen den eigenen Rechner (auch geplante Aufgaben, Zertifikate, Ereignisse, RDP, verschlüsseltes DCOM), alle Sperren der Transport-Schicht mit Testservern bzw. ohne Server (LDAP-Attribut- und Filtersperren, Sitzungsoptionen, Veeam-Anmeldung und -Abmeldung über HTTPS), das Veeam-Skript mit nachgebauten Veeam-Befehlen unter Windows PowerShell 5.1 und PowerShell 7, Dokumenterzeugung, Spurentest. **Nur mit Beispieldaten geprüft:** Hyper-V (einschließlich ISO-Erkennung und Recovery-Checkpoints), Serverrollen (DNS, SQL, Zertifizierungsstelle, WSUS), BitLocker mit Administratorrechten, die gesamte AD-Auswertung, Failover-Cluster, Veeam (REST-Antworten und Eigenschaften der Veeam-Objekte nach Dokumentation nachgebaut; Feldnamen können je Version abweichen). **Nicht geprüft:** Laufzeit und Datenmenge auf großen Systemen (z. B. Ereignisprotokolle mit sehr vielen Fehlern, Hosts mit vielen VMs, Domänen mit sehr vielen Konten). **Noch nicht in einer echten Umgebung geprüft:** Kerberos-Anmeldung, LDAP gegen einen echten DC (Signierung/Verschlüsselung, seitenweises Lesen, Replikationsdaten), PowerShell-Remoting auf andere Rechner, ein echter Failover-Cluster (Klassen und Felder von `root\MSCluster`, Zuordnung der CSVs und ihrer Besitzer, Verhalten bei installiertem Feature mit gestopptem Clusterdienst: dann vermutlich ein Hinweis beim Server), ein echter Veeam-Server (REST-API v12/v13 mit Feldnamen und Statuscodes, z. B. ob ein Konto ohne Rolle 401 oder 403 erhält; Rechte der Rolle „Backup Viewer“; Eigenschaften des Veeam-Moduls v11/v12 per Remoting, auch Datumsformate und Unveränderbarkeit), AppLocker/Constrained Language Mode, echte Server- und Netzwerkhardware.
