// Erzeugt aus der Tabelle „Konten und Rechte“ des Datenblatts; der Test DatenblattAccessTableMatchesCatalog hält beide gleich.
using ItDoku.Core;

namespace ItDoku.Core.Access;

public static partial class AccessCatalog
{
    /// <summary>Alle Einträge in der Reihenfolge des Datenblatts.</summary>
    public static IReadOnlyList<AccessGuide> All { get; } =
    [
        new(
            Key: "windows",
            Title: "Windows",
            Account: "Konto mit Leserechten per WMI (Domänenkonto oder lokaler Administrator); ohne Profil das angemeldete Konto",
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["windows"],
            Ports: "5985/5986 (WinRM) bzw. 135 und 49152–65535 (DCOM/RPC)",
            Rejected: null,
            Denied: "Dienste, Software und lokale Administratoren lassen sich meist nur mit lokalen Administratorrechten lesen: das Konto in die lokale Gruppe „Administratoren“ aufnehmen.",
            Setup: """
            Angemeldetes Domänenkonto (Kerberos) oder ein eingegebenes Konto (an Domänencontrollern nur Domänenkonten, siehe Active Directory). Dienste, Software und lokale Administratoren lassen sich remote meist nur mit lokalen Administratorrechten lesen.
            """),
        new(
            Key: "activedirectory",
            Title: "Active Directory",
            Account: "Domänenkonto (DOMÄNE\\Name oder name@domäne); lokale Konten gehen nie an Domänencontroller",
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["activedirectory"],
            Ports: "389 (LDAP)",
            Rejected: "Nur Domänenkonten werden am Domänencontroller angenommen: Profil mit Domäne eintragen (DOMÄNE\\Name).",
            Denied: "Jedes Domänenkonto liest das meiste; für feingranulare Kennwortrichtlinien Leserecht auf den „Password Settings Container“ delegieren.",
            Setup: """
            Nur Domänenkonten (`DOMÄNE\Name` oder `name@domäne`); lokale Profile (`.\Name` oder ohne Domäne) werden an Domänencontrollern gar nicht versucht, weder für AD (LDAP) noch für die Windows-Abfrage (CIM), weil ein DC keine lokalen Konten hat und ein falsches Kennwort als Fehlversuch des gleichnamigen Domänenkontos zählte. Gibt es kein Domänenprofil, wird am DC das angemeldete Konto verwendet. Als DC gilt ein System mit offenen Ports 88 und 389; bei abgeschalteter Suche sind die Ports unbekannt, dann greift dieser Schutz nicht (Domänencontroller dann nur mit Domänenprofilen oder dem angemeldeten Konto eintragen). Jedes Domänenkonto liest das meiste. Feingranulare Kennwortrichtlinien sind ohne Domänen-Admin-Rechte meist nicht sichtbar (das Dokument weist darauf hin); dafür reicht auch ein Konto mit delegiertem Leserecht auf den „Password Settings Container“.
            """),
        new(
            Key: "bmc",
            Title: "iDRAC / iLO / iRMC / XCC",
            Account: "lokales Konto des Management-Boards mit Leserolle (iDRAC „Read Only“, iLO „Login“, iRMC „User“, XCC „Read Only“)",
            Purpose: CredentialPurpose.Bmc,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["redfish"],
            Ports: "443 (HTTPS)",
            Rejected: "Ein Konto des Management-Boards selbst verwenden (ohne Domäne) mit Zweck „Nur Management-Boards“; manche Boards sperren die Adresse nach Fehlversuchen.",
            Denied: null,
            Setup: """
            eigener lokaler Benutzer mit Leserecht (iDRAC „Read Only“, iLO nur „Login“, iRMC „User“, XCC „Read Only“), als Profil mit Benutzer und Kennwort ohne Domäne und dem Zweck „Nur Management-Boards“ (Befehlszeile: `--purpose bmc`). Ein gemeinsames Konto für alle BMCs genügt; mehrere Profile werden der Reihe nach versucht.
            """),
        new(
            Key: "vcenter",
            Title: "vCenter",
            Account: "vSphere-Konto mit Domäne (z. B. itdoku@vsphere.local) und Rolle „Nur lesen“ auf oberster Ebene",
            Purpose: CredentialPurpose.Virtualization,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["vcenter"],
            Ports: "443 (HTTPS)",
            Rejected: "Konto mit Domäne (z. B. itdoku@vsphere.local) und Zweck „Nur Virtualisierung“ verwenden.",
            OnlyOwnPurpose: true,
            Denied: "Rolle „Read-only“ auf der obersten Ebene vergeben und an untergeordnete Objekte weitergeben; für Lizenzen zusätzlich „Global.Licenses“.",
            Setup: """
            eigenes SSO-Konto (z. B. `itdoku@vsphere.local`) oder ein AD-Konto, mit der Rolle „Read-only“ auf der obersten Ebene (vCenter), weitergegeben an untergeordnete Objekte. Für die Lizenzen zusätzlich das Recht „Global.Licenses“ (ohne fehlen nur die Lizenzen). Als Profil mit Benutzer und Kennwort mit Domäne und dem Zweck „Nur Virtualisierung“ (Befehlszeile: `--purpose virtualisierung`); mit anderem Zweck geht kein Profil ans vCenter. Ohne ein solches Profil wird ein gefundenes vCenter nicht abgefragt (wie ein BMC ohne passendes Profil); es fehlt dann ohne eigenen Hinweis im Dokument.
            """),
        new(
            Key: "esxi",
            Title: "ESXi (ohne vCenter)",
            Account: "lokaler Benutzer ohne Domäne mit Rolle „Read-only“ am Host (nicht root)",
            Purpose: CredentialPurpose.Virtualization,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["esxi"],
            Ports: "443 (HTTPS)",
            Rejected: "Lokalen Benutzer des Hosts ohne Domäne mit Zweck „Nur Virtualisierung“ verwenden.",
            Denied: "Dem Benutzer am Host die Rolle „Read-only“ geben.",
            Setup: """
            lokaler Benutzer mit der Rolle „Read-only“ am Host (nicht `root`), als Profil ohne Domäne mit dem Zweck „Nur Virtualisierung“.
            """),
        new(
            Key: "proxmox",
            Title: "Proxmox",
            Account: "API-Token mit Rolle PVEAuditor (Art „API-Token (Proxmox)“)",
            Purpose: null,
            Kinds: [CredentialKind.ApiToken],
            Platforms: [],
            Collectors: ["proxmox"],
            Ports: "8006 (HTTPS)",
            Rejected: "Token-ID (benutzer@realm!name) und Geheimnis prüfen; das Token darf nicht abgelaufen sein.",
            Denied: "Bei Rechtetrennung braucht das Token die Rolle selbst: pveum acl modify / -token 'itdoku@pve!doku' -role PVEAuditor.",
            Setup: """
            eigener Benutzer (z. B. `itdoku@pve`) mit der Rolle `PVEAuditor` auf `/`, dazu ein API-Token (`pveum user token add itdoku@pve doku`). Neue Tokens haben standardmäßig „Rechtetrennung“: dann braucht das Token die Rolle zusätzlich selbst (`pveum acl modify / -token 'itdoku@pve!doku' -role PVEAuditor`). Ohne `Sys.Audit` (in `PVEAuditor` enthalten) fehlen Cluster-Zustand, Knotendaten und Sicherungsjobs. Ein Token je Cluster; mehrere Tokens werden der Reihe nach versucht. Nach dem Lauf kann der Kunde das Token löschen.
            """),
        new(
            Key: "veeam",
            Title: "Veeam",
            Account: "Veeam-Rolle „Backup Viewer“ und Remoting-Recht auf dem VBR-Server (Remote Management Users)",
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["veeam"],
            Ports: "5985 (Remoting) bzw. 9419 (REST)",
            Rejected: null,
            Denied: "Konto in „Remote Management Users“ aufnehmen und in Veeam die Rolle „Backup Viewer“ geben.",
            Setup: """
            PowerShell-Remoting (zuerst): Remoting-Recht auf dem VBR-Server (Mitglied von „Remote Management Users“ oder Administrator) und die Veeam-Rolle „Backup Viewer“; das angemeldete Domänenkonto genügt. REST-Rückfall: eingegebenes Konto mit „Backup Viewer“ (Kennwortprofil; die API kennt kein Kerberos). Lehnt Veeam ein Konto ab, das sich im selben Lauf schon angemeldet hat, wird es nicht gesperrt („keine Rechte hier“). Steht ein Profil „angemeldetes Konto“ vor einem Kennwortprofil und scheitert Remoting, wird das Kennwortprofil an diesem Server nicht mehr versucht: Soll REST genutzt werden, das Kennwortprofil zuerst eintragen. Ob „Backup Viewer“ über die REST-API alle Teile lesen darf (insbesondere das Konfigurations-Backup), ist noch nicht an einem echten Server geprüft; fehlende Teile zeigt das Dokument als „nicht gelesen“.
            """),
        new(
            Key: "failover-cluster",
            Title: "Failover-Cluster",
            Account: "wie Windows, mit lokalen Administratorrechten auf dem Knoten",
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: [],
            Ports: "5985/5986 (WinRM) bzw. 135 und 49152–65535 (DCOM/RPC)",
            Rejected: null,
            Denied: "Lesen von root\\MSCluster verlangt lokale Administratorrechte auf dem Knoten.",
            Setup: """
            wie Windows; Lesen von `root\MSCluster` verlangt in der Regel lokale Administratorrechte auf dem Knoten.
            """),
        new(
            Key: "snmp",
            Title: "Netzwerk",
            Account: "SNMPv3-Benutzer mit Leserechten (authPriv) oder Lese-Community",
            Purpose: null,
            Kinds: [CredentialKind.SnmpV3, CredentialKind.SnmpCommunity],
            Platforms: [],
            Collectors: ["snmp"],
            Ports: "161/UDP (SNMP)",
            Rejected: "SNMPv3-Benutzer, Kennwörter und Verfahren (Auth/Priv) am Gerät prüfen, bei v2c die Community.",
            Denied: "Dem Benutzer eine Lese-View auf die nötigen MIB-Bäume geben (siehe Datenblatt).",
            Setup: """
            SNMPv3-Benutzer mit authPriv und einer Lese-View (mindestens die im Datenblatt unter „Netzwerkgeräte“ genannten MIB-Bäume, für USVs zusätzlich UPS-MIB 1.3.6.1.2.1.33 und die Herstellerbäume 1.3.6.1.4.1.318.1.1.1 bzw. 1.3.6.1.4.1.534.1, für Cisco-AireOS-Controller 1.3.6.1.4.1.14179 und 1.3.6.1.4.1.9.9.512, .513 und .521; ohne Schreib-View), alternativ eine reine Lese-Community (v2c, unverschlüsselt). Für SSH siehe „Netzwerkgeräte (SSH-CLI)“.
            """),
        new(
            Key: "linux",
            Title: "Linux",
            Account: "SSH-Konto ohne besondere Rechte (am besten mit Schlüssel)",
            Purpose: CredentialPurpose.Linux,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: [],
            Collectors: ["linux"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: "Für Seriennummer, LVM, Firewall und Container den sudoers-Eintrag aus dem Datenblatt anlegen (nur genau diese Befehle).",
            Setup: """
            eigener Benutzer ohne besondere Rechte (am besten mit SSH-Schlüssel), Profil mit dem Zweck „Nur Linux (SSH)“. Ohne sudo fehlen Seriennummer, LVM, Firewall-Regeln, Crontabs der Benutzer, podman und auf rpm-Systemen die Updates. Mit sudo (je Lauf): ein Eintrag in sudoers mit `NOPASSWD` nur für genau diese Befehle mit genau diesen Argumenten, **ohne Platzhalter** (mit `*` oder ohne Argumente wären `docker`, `podman` und `firewall-cmd` root-gleich): `/usr/bin/cat /sys/class/dmi/id/product_serial`, `/usr/sbin/lvs --noheadings --units b --nosuffix --separator | -o vg_name,lv_name,lv_size`, `/usr/sbin/ufw status`, `/usr/bin/firewall-cmd --list-all`, `/usr/bin/ls -1p /var/spool/cron/crontabs /var/spool/cron/tabs /var/spool/cron`, `/usr/bin/docker ps -a --format {{.Names}}|{{.Image}}|{{.Status}}`, `/usr/bin/podman ps -a --format {{.Names}}|{{.Image}}|{{.Status}}`, `/usr/sbin/lldpctl -f keyvalue`, `/usr/bin/dnf -C -q check-update` (Pfade je Distribution prüfen; `|` in sudoers ggf. mit `\` schützen). Ohne Eintrag schlägt `sudo -n` fehl und wird protokolliert.
            """),
        new(
            Key: "netcli",
            Title: "Netzwerkgeräte (SSH-CLI)",
            Account: "SSH-Konto mit Leserechten, das die Konfiguration lesen darf",
            Purpose: CredentialPurpose.Network,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: ["cisco-ios", "aruba-cx", "hpe-procurve", "hpe-comware", "dell-os10", "cisco-9800-cli"],
            Collectors: ["netcli"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: "Der Rolle das Lesen der laufenden Konfiguration erlauben (z. B. privilege 15 oder Read-only-Rolle mit show running-config) oder ein enable-Kennwort eintragen.",
            Setup: """
            eigener Benutzer mit Leserechten, der zusätzlich die laufende Konfiguration lesen darf, als Profil mit dem Zweck „Nur Netzwerkgeräte (SSH)“. Cisco IOS: am besten ein Konto, das per TACACS+-Autorisierung bzw. `privilege exec level` nur die genannten show-Befehle darf; sonst ein Konto der Stufe 1 plus enable-Kennwort (ohne enable fehlt dann die Konfiguration). Bei den anderen Plattformen die Rolle vorab am Gerät prüfen: Viele reine Leserollen zeigen die Konfiguration nicht; dann fehlt im Dokument nur die Konfiguration (Hinweis „Konfiguration nicht lesbar“). ProCurve: ein enable mit Benutzername unterstützt ITDoku nicht.
            """),
        new(
            Key: "storagecli",
            Title: "Speichersysteme (SSH-CLI)",
            Account: "Konto mit reiner Leserolle (MSA/ME „monitor“, Nimble „guest“, ETERNUS „Monitor“)",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: ["hpe-msa", "dell-me", "hpe-nimble", "fujitsu-eternus"],
            Collectors: ["storagecli"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: null,
            Setup: """
            eigener Benutzer mit reiner Leserolle als Profil mit dem Zweck „Nur Speichersysteme (SSH, API)“: MSA/ME Rolle `monitor` (Schnittstelle CLI), Nimble/Alletra 6000 Rolle `guest` (sieht nicht alles, sonst `operator`), ETERNUS Rolle `Monitor`. Ein Befehl, den die Rolle nicht darf, steht als Hinweis im Dokument; die übrigen werden gelesen.
            """),
        new(
            Key: "powerstore",
            Title: "Dell PowerStore (API)",
            Account: "lokaler Benutzer mit Rolle Operator",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["dell-powerstore"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: """
            eigener lokaler Benutzer mit der Rolle **Operator** (laut Dell nur Überwachen, voller Lesezugriff), als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. Ob Operator jeden gelesenen Bereich sehen darf, ist nicht belegt; ein Abschnitt ohne Recht steht als Hinweis im Dokument.
            """),
        new(
            Key: "unity",
            Title: "Dell Unity (API)",
            Account: "lokaler Benutzer mit Rolle Operator",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["dell-unity"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: """
            eigener lokaler Benutzer mit der Rolle **Operator** (nur lesen), als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. Ob Operator jeden gelesenen Bereich sehen darf, ist nicht belegt; ein Abschnitt ohne Recht steht als Hinweis im Dokument.
            """),
        new(
            Key: "hpe-wsapi",
            Title: "HPE 3PAR / Primera / Alletra (API)",
            Account: "lokaler Benutzer mit Rolle browse in der Domäne all",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["hpe-3par", "hpe-alletra"],
            Collectors: ["storageapi"],
            Ports: "8080 (3PAR) bzw. 443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: """
            eigener lokaler Benutzer mit der Rolle **browse** (nur lesen) in der Domäne `all`, als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. WSAPI muss auf dem System laufen (`showwsapi`, sonst `startwsapi`, bei 3PAR zusätzlich `setwsapi -https enable`). Dass browse jeden gelesenen Bereich sehen darf (Konten, Ereignisse, Remote Copy), ist nur durch Drittquellen belegt; ein Abschnitt ohne Recht steht als Hinweis im Dokument. Jede Abfrage belegt eine Sitzung, ITDoku gibt sie am Ende frei.
            """),
        new(
            Key: "santricity",
            Title: "NetApp E-Series / Lenovo DE (API)",
            Account: "Benutzer „monitor“ (Kennwort in System Manager setzen)",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["netapp-eseries", "lenovo-de"],
            Collectors: ["storageapi"],
            Ports: "8443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: """
            der eingebaute Benutzer **monitor** (nur lesen; Kennwort in System Manager unter Zugriffsverwaltung setzen) oder ein LDAP-Konto mit nur der Rolle Monitor, als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. Ob monitor Hardware-Inventar und Ausfälle lesen darf, ist nicht belegt (ein Abschnitt ohne Recht steht als Hinweis im Dokument, dann ohne „OK“). Mit SAML geht kein Basic.
            """),
        new(
            Key: "synology",
            Title: "Synology DSM (API)",
            Account: "lokales Konto in „administrators“ ohne Zwei-Faktor-Anmeldung",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["synology-dsm"],
            Collectors: ["storageapi"],
            Ports: "5001 (HTTPS)",
            Rejected: "Zwei-Faktor-Anmeldung am Konto ausschalten; hat das NAS die Adresse gesperrt (Auto Block), dort freigeben.",
            Denied: null,
            Setup: """
            eigener lokaler Benutzer in der Gruppe **administrators**, ohne Zwei-Faktor-Anmeldung, als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. DSM kennt keine reine Leserolle für Systemeinstellungen; ob delegierte Verwaltung (DSM 7.2) über die API reicht, ist nicht belegt. ITDoku schickt nur Leseaufrufe (Wächter), das Konto könnte aber mehr: Kennwort lang und nur für ITDoku, nach der Dokumentation deaktivieren. Ohne Rechte fehlt der Abschnitt (Code 105, Hinweis). Das NAS sperrt nach Fehlversuchen die Adresse (Auto Block): ITDoku versucht es mit diesem Profil je Lauf genau einmal; lehnt das NAS das Konto ab (deaktiviert, keine Rechte), kann wie überall ein weiteres Speicherprofil folgen (begrenzt, siehe „Schutz vor Kontosperren“). Das Kennwort muss wie bei den übrigen Speicherprofilen aus druckbaren ASCII-Zeichen bestehen (ein Profil gilt für alle Speichersysteme, auch die mit Basic).
            """),
        new(
            Key: "ontap",
            Title: "NetApp ONTAP (API)",
            Account: "lokaler Benutzer mit Rolle readonly und Anwendung http",
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["netapp-ontap"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: "Ohne die Anwendung „http“ lehnt ONTAP das Konto wie ein falsches Kennwort ab: security login create … -application http -authentication-method password -role readonly.",
            Denied: "Verweigert readonly die Volumes, eine eigene Rolle mit Lesezugriff auf /api anlegen.",
            Setup: """
            eigener lokaler Benutzer mit der Rolle `readonly` und der Anwendung `http` mit Kennwort (`security login create -user-or-group-name <name> -application http -authentication-method password -role readonly`), als „Benutzer und Kennwort“ mit dem Zweck „Nur Speichersysteme (SSH, API)“. Ohne die Anwendung `http` lehnt ONTAP das Konto ab wie ein falsches Kennwort; das Profil ist dann für den ganzen Lauf gesperrt, auch für Speichersysteme per SSH-CLI. Laut NetApp-KB verweigert die Rolle `readonly` bei manchen Versionen die Volumes (Code 6); dann eine eigene Rolle mit Lesezugriff auf `/api` anlegen. Ein Abschnitt ohne Recht steht als Hinweis im Dokument.
            """),
        new(
            Key: "fortigate",
            Title: "FortiGate",
            Account: "REST-API-Administrator mit Profil super_admin_readonly, Trusted Host dieses Rechners",
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["fortigate"],
            Collectors: ["firewall"],
            Ports: "443 (HTTPS)",
            Rejected: "„Trusted Hosts“ des REST-API-Administrators auf die Adresse dieses Rechners prüfen; Schlüssel ggf. neu erzeugen.",
            Denied: null,
            Setup: """
            eigener REST-API-Administrator (System > Administratoren > REST API Admin) mit dem Profil `super_admin_readonly` oder einem eigenen Profil mit Leserechten für alle Bereiche, „Trusted Hosts“ auf die Adresse des Jump-Hosts, ohne PKI-Gruppe; den erzeugten Schlüssel als Profil „API-Schlüssel (FortiGate, Palo Alto)“ mit der Firewall „FortiGate“ eintragen (Befehlszeile `--firewall-key fortigate`). Was das Profil nicht lesen darf, steht als Hinweis im Dokument; die übrigen Bereiche werden gelesen. Ob `super_admin_readonly` für REST-API-Administratoren auf jeder FortiOS-Version alle Bereiche liest, ist nicht geprüft.
            """),
        new(
            Key: "panos",
            Title: "Palo Alto PAN-OS",
            Account: "Administrator mit Rolle superreader, XML-API „Configuration“ und „Operational Requests“",
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["panos"],
            Collectors: ["firewall"],
            Ports: "443 (HTTPS)",
            Rejected: "Fehlt der Rolle „Operational Requests“, sieht das wie ein abgelehnter Schlüssel aus; sonst den Schlüssel neu erzeugen.",
            Denied: null,
            Setup: """
            eigener Administrator mit der Rolle `superreader` (Superuser, nur lesen) oder einer Admin-Rolle mit Lesezugriff, dazu unter „XML API“ nur „Configuration“ und „Operational Requests“; mit diesem Konto einen API-Schlüssel erzeugen (beim Kunden per POST, damit Benutzer und Kennwort nicht in der Adresse und im Protokoll der Firewall stehen: `curl -k -X POST -d "type=keygen" --data-urlencode "user=…" --data-urlencode "password=…" https://<firewall>/api/`; wenn möglich mit Ablaufzeit des Schlüssels in den Einstellungen) und als Profil „API-Schlüssel (FortiGate, Palo Alto)“ mit der Firewall „Palo Alto“ eintragen (Befehlszeile `--firewall-key panos`). Verwaltung über die Management-Schnittstelle oder ein Verwaltungsprofil mit HTTPS, Zugriff auf die Adresse des Jump-Hosts beschränken. Was die Rolle nicht lesen darf, steht als Hinweis im Dokument; die übrigen Bereiche werden gelesen. Fehlt der Rolle „Operational Requests“, scheitert schon die erste Abfrage, und das sieht aus wie ein abgelehnter Schlüssel. Das Zertifikat der Firewall ist beim ersten Kontakt ungeprüft: Den Schlüssel nach dem Einsatz widerrufen (Kennwort des API-Administrators ändern oder Konto löschen). An einer echten Firewall nicht geprüft.
            """),
        new(
            Key: "sophos",
            Title: "Sophos Firewall (SFOS)",
            Account: "Administrator mit Leseprofil, API für diesen Rechner freigegeben",
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["sophos"],
            Collectors: ["firewall"],
            Ports: "4444 (HTTPS)",
            Rejected: "Unter „Sicherung & Firmware > API“ die API einschalten und die Adresse dieses Rechners freigeben.",
            Denied: null,
            Setup: """
            eigener Administrator (Benutzertyp Administrator) mit einem Administrationsprofil, das alle Bereiche nur lesen darf; beim Kunden unter „Sicherung & Firmware > API“ die API einschalten und nur die Adresse des Jump-Hosts freigeben; Benutzer und Kennwort als Profil „Benutzer und Kennwort“ mit dem Zweck „Nur Firewalls (API)“ eintragen (Befehlszeile `--user` mit `--purpose firewall`), Standardport 4444 (Port der Verwaltungsoberfläche). Das Kennwort geht mit jeder Anfrage an die Firewall, deren Zertifikat beim ersten Kontakt ungeprüft ist: nach dem Einsatz ändern oder das Konto löschen und die API wieder ausschalten. Ob die API mit einem Profil nur mit Leserechten alle Bereiche liest, sagt keine Quelle von Sophos und ist nicht geprüft; was das Profil nicht lesen darf, steht als Hinweis im Dokument, die übrigen Bereiche werden gelesen. Die API liefert zu Administratoren nur die Liste aller Benutzer (mit Namen, E-Mail und Kennwort-Hash); ITDoku übernimmt davon nur Anmeldename, Profil, Zustand und Adressbeschränkung der Administratoren. An einer echten Firewall nicht geprüft.
            """),
        new(
            Key: "unifi",
            Title: "UniFi Network",
            Account: "API-Schlüssel eines Administrators „View Only“ oder lokales Konto „View Only“ ohne Zwei-Faktor",
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.ApiKey, CredentialKind.UserPassword],
            Platforms: ["unifi"],
            Collectors: ["wlan"],
            Ports: "443 bzw. 8443 (HTTPS)",
            Rejected: "Lokales Konto ohne Zwei-Faktor verwenden (kein UI-/Cloud-Konto) bzw. den Schlüssel neu erzeugen.",
            Denied: null,
            Setup: """
            ab UniFi Network 10 am besten ein API-Schlüssel (unter „Integrations“ des Controllers erzeugen; die Rechte folgen dem Administrator, der ihn anlegt, daher von einem Administrator mit der Rolle „View Only“ bzw. nur lesend), Profil „API-Schlüssel“ mit Plattform UniFi (Befehlszeile `--wlan-key unifi`). Für ältere Controller oder für die Liste der Administratoren ein lokales Konto mit der Rolle „View Only“ bzw. nur lesend, ohne Zwei-Faktor-Anmeldung und kein UI-/Cloud-Konto, als „Benutzer und Kennwort“ mit dem Zweck „Nur WLAN-Controller (API)“ (Befehlszeile `--user` mit `--purpose wlan`); die Administratorenliste sieht nur ein Super-Administrator. Standardport 443 (UniFi OS), eine selbst betriebene Network Application meist 8443 (`10.0.0.5=unifi:8443`). Nach dem Einsatz Schlüssel bzw. Konto löschen. An einem echten Controller nicht geprüft.
            """),
        new(
            Key: "omada",
            Title: "TP-Link Omada",
            Account: "API-Schlüssel mit Recht „View“ oder Client-Anwendung mit Leserolle",
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["omada"],
            Collectors: ["wlan"],
            Ports: "8043 bzw. 443 (HTTPS)",
            Rejected: "Schlüssel bzw. „Client-ID:Client-Secret“ prüfen; die Anwendung braucht Zugriff auf alle Sites.",
            Denied: null,
            Setup: """
            unter Einstellungen > Plattform-Integration > Open API: ab Controller 6.4 einen API-Schlüssel mit Recht „View“ (nur lesen), sonst (ab 5.12) eine Anwendung im Client-Modus mit einer Rolle, die nur lesen darf, und Zugriff auf alle Sites; als Profil „API-Schlüssel“ mit Plattform Omada, Schlüssel = API-Schlüssel oder „Client-ID:Client-Secret“ (Befehlszeile `--wlan-key omada`). Nötig sind Leserechte für Geräte und die Site-Einstellungen (Netze, WLAN, Profile); für Name und Version des Controllers „Global Other Setting View Only“. Standardport 8043, Hardware-Controller (OC200/OC300) meist 443. Nach dem Einsatz Schlüssel bzw. Anwendung löschen. An einem echten Controller nicht geprüft.
            """),
        new(
            Key: "aruba",
            Title: "HPE Aruba (AOS 8, Instant)",
            Account: "lokales Konto mit Rolle „read-only“ (Instant: REST-API einschalten)",
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["aruba-os8", "aruba-instant"],
            Collectors: ["wlan"],
            Ports: "4343 (HTTPS)",
            Rejected: "Bei Instant die REST-API einschalten (allow-rest-api, commit apply).",
            Denied: null,
            Setup: """
            ein lokales Verwaltungskonto mit der Rolle „read-only“ als „Benutzer und Kennwort“ mit dem Zweck „Nur WLAN-Controller (API)“ (Befehlszeile `--user` mit `--purpose wlan`); AOS 8 am Mobility Conductor bzw. Controller (`mgmt-user <Name> read-only`), Instant am virtuellen Controller. Bei Instant zusätzlich die REST-API einschalten (`allow-rest-api`, danach `commit apply`) und die IPv4-Adresse des Conductor-AP eintragen. Standardport 4343. Nach dem Einsatz Konto löschen und bei Instant die REST-API wieder ausschalten. An einem echten Gerät nicht geprüft.
            """),
        new(
            Key: "cisco-9800",
            Title: "Cisco Catalyst 9800",
            Account: "lokales Konto Privilege 1 mit NACM-Leseregeln (ab IOS-XE 17.5)",
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["cisco-9800"],
            Collectors: ["wlan"],
            Ports: "443 (HTTPS) bzw. 22 (SSH)",
            Rejected: "RESTCONF einschalten (restconf, ip http secure-server); Benutzer und Kennwort nur aus ASCII-Zeichen.",
            Denied: "NACM-Leseregeln laden: request platform software yang-management nacm populate-read-rules privilege 1.",
            Setup: """
            ab IOS-XE 17.5 ein lokales Konto mit Privilege 1 und den NACM-Leseregeln des Herstellers (`request platform software yang-management nacm populate-read-rules privilege 1`), als „Benutzer und Kennwort“ mit dem Zweck „Nur WLAN-Controller (API)“ (Befehlszeile `--user` mit `--purpose wlan`), Benutzer und Kennwort nur aus ASCII-Zeichen (ohne Umlaute), Benutzer ohne Doppelpunkt und ohne Leerzeichen am Rand (sonst bekommt der 9800 das Profil nicht; die Befehlszeile weist beim Benutzer darauf hin). Vor 17.5 verlangt RESTCONF Privilege 15, also ein Konto mit Schreibrechten (ITDoku sendet trotzdem nur GET; Restrisiko). RESTCONF muss eingeschaltet sein (`restconf`, `ip http secure-server`). Standardport 443. Über die SSH-CLI: Profil „Nur Netzwerkgeräte (SSH)“; welche Show-Befehle mit niedrigerem Privilege laufen, ist nicht geprüft (abgelehnte Befehle stehen als Hinweis im Ergebnis); die Konfiguration (und damit Sicherheit, VLANs und RADIUS) braucht Privilege 15 oder ein enable-Kennwort, also Schreibrechte (ITDoku sendet trotzdem nur die festen Show-Befehle; Restrisiko). Nach dem Einsatz Konto löschen. An einem echten Gerät nicht geprüft.
            """),
    ];
}
