using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Abschnitt eines über die API gelesenen Speichersystems (NetApp ONTAP, Dell PowerStore, Dell Unity, HPE 3PAR/Primera/Alletra,
/// NetApp E-Series und Lenovo DE über SANtricity, Synology DSM) im
/// Kapitel Speichersysteme.
/// </summary>
public static partial class DocumentBuilder
{
    private static Section StorageApiSystemSection(CollectorOutput o)
    {
        var d = o.Data["storageapi"]!;
        var sys = d["system"];
        // Die Plattform bestimmt die Begriffe und Tabellen (IDs wie in StorageApiPlatforms; der Bericht kennt die Collectors nicht).
        var platform = Str(d, "platform");
        var hpe = platform is "hpe-3par" or "hpe-alletra";
        var santricity = platform is "netapp-eseries" or "lenovo-de";
        var synology = platform == "synology-dsm";
        var s = new Section(StorageCliName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            ("Plattform", $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            ("Adresse", o.Target),
            ("Zugang", Str(d, "api")),
            ("Modell", Str(sys, "model")),
            ("Seriennummer", Str(sys, "serial")),
            ("Version", Str(sys, "firmware")),
            ("Standort", Str(sys, "location")),
            ("Kontakt", Str(sys, "contact")),
            ("Verwaltungsadresse", Str(sys, "managementIp")),
            ("DNS", JoinParts(Str(sys, "dnsDomains"), Str(sys, "dnsServers"))),
            ("NTP", Str(sys, "ntpServers")),
            ("Zeitzone", Str(sys, "timezone")),
            ("Gateway", Str(sys, "gateway")),
            ("Arbeitsgruppe", Str(sys, "workgroup")),
            ("Arbeitsspeicher", Str(sys, "memory")),
            ("Laufzeit", Str(sys, "uptime")),
            ("Dienste", Str(sys, "services")),
            ("Firewall", Str(sys, "firewall")),
            ("Pflicht zur Zwei-Faktor-Anmeldung", Str(sys, "twoFactor")),
            ("Auto Block", Str(sys, "autoBlock")),
            ("Sicherheitsberater", Str(sys, "securityAdvisor")),
            ("Systemzustand", Str(sys, "state")),
            ("WWN", Str(sys, "wwn")),
            ("AutoSupport", Str(sys, "autoSupport")),
            ("Hot-Spares", Str(sys, "hotSpares")),
            ("Syslog-Ziel", Str(sys, "syslog")),
            ("Knoten", Str(sys, "nodes")),
            ("Kapazität", Str(sys, "capacity")),
            (platform switch { "dell-powerstore" => "Appliances", "dell-unity" => "Storage-Prozessoren", _ when santricity => "Controller", _ => "Knoten" },
                CountText(d, "controllers")),
            ("Verschlüsselung ruhender Daten", Str(sys, "encryption")),
            ("All-Flash", Str(sys, "allFlash")),
            ("Laufwerke", CountText(d, "disks")),
            (platform == "dell-unity" ? "LUNs" : "Volumes", CountText(d, "volumes")),
            ("Freigegebene Ordner", synology ? CountText(d, "shares") : null),
            ("Snapshots", Str(sys, "snapshots")),
            ("Remote Copy", Str(sys, "remoteCopy")),
            ("Nicht lizenziert", Str(sys, "unlicensed")),
            ("Erkannt über", Str(d, "detectedBy")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        // Nur was das System selbst meldet (Zustände, Ereignisse); keine eigenen Schwellen.
        var problems = Rows(d, "problems").Select(p => p.ToString()).ToList();
        if (problems.Count > 0) s.Note("Vom System gemeldet: " + string.Join("; ", problems) + ".");
        // WSAPI v1 hat keinen Endpunkt für den Zustand der Hardware: ohne Probleme trotzdem kein „alles in Ordnung“.
        if (hpe) s.Note("Den Zustand von Knoten, Gehäusen, Netzteilen, Lüftern und Batterien sowie NTP und DNS liefert WSAPI v1 nicht; "
                        + "dafür die Systemverwaltung (SSMC) oder die CLI ansehen.");
        if (santricity) s.Note("Das Ereignisprotokoll (MEL) liest ITDoku nicht; die vom System gemeldeten Ausfälle (Recovery Guru) stehen oben, "
                               + "sofern sie lesbar waren (sonst steht ein Hinweis bei den Warnungen).");
        if (synology) s.Note("Lüfter, Netzteile und Temperaturen liest ITDoku über SNMP (Kapitel Speichersysteme (SNMP), sofern SNMP am NAS an ist); "
                             + "über die API gibt es deshalb kein „OK“, nur die vom System gemeldeten Probleme.");
        switch (platform)
        {
            case "dell-powerstore":
                PowerStoreTables(s, d);
                return s;
            case "dell-unity":
                UnityTables(s, d);
                return s;
            case "hpe-3par" or "hpe-alletra":
                HpeTables(s, d);
                return s;
            case not null when santricity:
                SantricityTables(s, d);
                return s;
            case not null when synology:
                SynologyTables(s, d);
                return s;
        }

        AddIfFilled(s, "Knoten", sub => sub.Table(["Knoten", "Modell", "Seriennummer", "Version", "HA-Partner", "Zustand", "Verwaltung", "Service-Prozessor"],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "version", "haPartner", "status", "ip")
                .Append(JoinParts(Str(n, "spIp"), Str(n, "spState") is { } st ? $"({st})" : null) ?? "").ToList())));
        AddIfFilled(s, "Aggregates", sub => sub.Table(["Aggregate", "Knoten", "Größe", "Belegt", "Frei", "Belegt %", "RAID", "Laufwerke", "Zustand"],
            Rows(d, "pools").Select(p => Cells(p, "name", "node", "size", "used", "free", "usedPercent", "raid", "diskCount", "status"))));
        AddIfFilled(s, "SVMs (Storage VMs)", sub => sub.Table(["SVM", "Art", "Protokolle", "SMB-Name", "AD-Domäne", "Zustand"],
            Rows(d, "svms").Select(v => Cells(v, "name", "subtype", "protocols", "cifsName", "adDomain", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "SVM", "Aggregate", "Größe", "Belegt", "Belegt %", "Pfad", "Snapshot-Richtlinie", "Effizienz", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "svm", "pool", "size", "used", "usedPercent", "path", "snapshotPolicy", "efficiency", "status"))));
        AddIfFilled(s, "LUNs", sub => sub.Table(["LUN", "SVM", "Größe", "Belegt", "Betriebssystem", "Zugeordnet", "Zustand"],
            Rows(d, "luns").Select(l => Cells(l, "name", "svm", "size", "used", "osType", "mapped", "status"))));
        AddIfFilled(s, "Initiatorgruppen", sub => sub.Table(["Gruppe", "SVM", "Typ", "Initiatoren"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "svm", "type", "ids"))));
        AddIfFilled(s, "Zuordnungen (LUN-Mapping)", sub => sub.Table(["LUN", "Initiatorgruppe", "LUN-Nummer", "SVM"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun", "svm"))));
        AddIfFilled(s, "SMB-Freigaben", sub => sub.Table(["SVM", "Freigabe", "Pfad", "Berechtigungen", "ABE", "Verschlüsselung", "Kommentar"],
            Rows(d, "shares").Select(x => Cells(x, "svm", "name", "path", "acls", "abe", "encryption", "comment"))));
        AddIfFilled(s, "NFS-Export-Richtlinien", sub => sub.Table(["SVM", "Richtlinie", "Regeln (Clients: Zugriff)"],
            Rows(d, "exports").Select(x => Cells(x, "svm", "name", "rules"))));
        AddIfFilled(s, "Snapshot-Richtlinien", sub => sub.Table(["SVM", "Richtlinie", "Aktiv", "Zeitpläne (Anzahl)", "Kommentar"],
            Rows(d, "snapshotPolicies").Select(x => Cells(x, "svm", "name", "enabled", "copies", "comment"))));
        AddIfFilled(s, "SnapMirror", sub => sub.Table(["Ziel", "Quelle", "Zustand", "Verzögerung", "Richtlinie", "Grund"],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "status", "lag", "policy", "reason"))));
        AddIfFilled(s, "Netzwerkschnittstellen (LIFs)", sub => sub.Table(["Schnittstelle", "SVM", "Adresse", "Heimat", "Aktuell", "Dienste", "Zustand"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "svm", "ip", "home", "current", "services", "status"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["Knoten", "Port", "Typ", "Geschwindigkeit", "MTU", "Broadcast-Domäne", "VLAN", "LAG-Mitglieder", "Zustand"],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "broadcastDomain", "vlan", "lagMembers", "status"))));
        AddIfFilled(s, "Shelves", sub => sub.Table(["Shelf", "Modell", "Seriennummer", "Modul", "Laufwerke", "Zustand"],
            Rows(d, "shelves").Select(x => Cells(x, "name", "model", "serial", "module", "disks", "status"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk", "Typ", "Größe", "Verwendung", "Aggregate", "Modell", "Seriennummer", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "usage", "pool", "model", "serial", "status"))));
        AddIfFilled(s, "Lizenzen", sub => sub.Table(["Paket", "Geltung", "Zustand", "Inhaber", "Ablauf", "Einhaltung"],
            Rows(d, "licenses").Select(x => Cells(x, "name", "scope", "state", "owners", "expiry", "compliance"))));
        AddIfFilled(s, "Konten", sub => sub.Table(["Konto", "Besitzer", "Rolle", "Gesperrt", "Anmeldewege"],
            Rows(d, "accounts").Select(x => Cells(x, "name", "owner", "role", "locked", "applications"))));
        AddIfFilled(s, "Ereignisse (Notfälle, Alarme, Fehler)", sub => sub.Table(["Zeit", "Stufe", "Knoten", "Meldung"],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "", Shorten(Str(e, "text") ?? "")])));
        return s;
    }

    /// <summary>Tabellen eines Dell PowerStore mit dessen Begriffen (Appliances, NAS-Server, Schutzrichtlinien).</summary>
    private static void PowerStoreTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Appliances", sub => sub.Table(["Appliance", "Modell", "Service-Tag", "Express-Service-Code", "Version", "Ausfalltoleranz Laufwerke"],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "expressCode", "version", "faultTolerance"))));
        AddIfFilled(s, "Gehäuse", sub => sub.Table(["Gehäuse", "Art", "Modell", "Seriennummer", "Teilenummer", "Appliance", "Zustand"],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial", "part", "appliance", "status"))));
        AddIfFilled(s, "Hardware", sub => sub.Table(["Komponente", "Art", "Modell", "Seriennummer", "Teilenummer", "Appliance", "Zustand"],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "part", "appliance", "status"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk", "Typ", "Größe", "Firmware", "Seriennummer", "Appliance", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "firmware", "serial", "appliance", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Appliance", "Größe", "Belegt", "Belegt %", "WWN", "Schutzrichtlinie", "Replikationsziel", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "wwn", "snapshotPolicy", "replicationTarget", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Hostgruppe", "Betriebssystem", "Initiatoren"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "group", "type", "ids"))));
        AddIfFilled(s, "Zuordnungen (Volume-Mapping)", sub => sub.Table(["Volume", "Host bzw. Hostgruppe", "LUN-Nummer"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, "NAS-Server", sub => sub.Table(["NAS-Server", "Zustand"], Rows(d, "svms").Select(v => Cells(v, "name", "status"))));
        AddIfFilled(s, "Dateisysteme", sub => sub.Table(["Dateisystem", "NAS-Server", "Größe", "Belegt", "Belegt %", "Zugriffsrichtlinie", "Schutzrichtlinie"],
            Rows(d, "filesystems").Select(f => Cells(f, "name", "svm", "size", "used", "usedPercent", "access", "protectionPolicy"))));
        AddIfFilled(s, "SMB-Freigaben", sub => sub.Table(["Freigabe", "Dateisystem", "Pfad", "ABE", "Verschlüsselung", "Beschreibung"],
            Rows(d, "shares").Select(x => Cells(x, "name", "filesystem", "path", "abe", "encryption", "comment"))));
        AddIfFilled(s, "NFS-Exporte", sub => sub.Table(["Export", "Dateisystem", "Pfad", "Standardzugriff", "Sicherheit", "Hosts"],
            Rows(d, "exports").Select(x => Cells(x, "name", "filesystem", "path", "defaultAccess", "security", "rules"))));
        AddIfFilled(s, "Schutzrichtlinien", sub => sub.Table(["Richtlinie", "Snapshot-Regeln", "Replikationsregeln", "Beschreibung"],
            Rows(d, "snapshotPolicies").Select(x => Cells(x, "name", "copies", "replication", "comment"))));
        AddIfFilled(s, "Replikation", sub => sub.Table(["Art", "Partnersystem", "Rolle", "Zustand", "Letzte Synchronisation"],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "role", "status", "lastSync"))));
        AddIfFilled(s, "Netzwerkadressen", sub => sub.Table(["Name", "Adresse", "Netz", "VLAN", "Gateway", "Appliance", "Verwendung"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "network", "vlan", "gateway", "appliance", "services"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["Appliance", "Port", "Art", "Geschwindigkeit", "MTU", "WWN", "Verbindung"],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "wwn", "status"))));
        AddIfFilled(s, "Konten", sub => sub.Table(["Konto", "Rolle", "Gesperrt", "Eingebaut", "Standardkennwort"],
            Rows(d, "accounts").Select(x => Cells(x, "name", "role", "locked", "builtIn", "defaultPassword"))));
        AddIfFilled(s, "Alarme (aktiv, Major und Critical)", sub => sub.Table(["Zeit", "Stufe", "Betroffen", "Meldung", "Bestätigt"],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "",
                Shorten(Str(e, "text") ?? ""), Str(e, "acknowledged") ?? ""])));
    }

    /// <summary>Tabellen eines Dell Unity mit dessen Begriffen (Storage-Prozessoren, DPE/DAE, LUNs, NAS-Server).</summary>
    private static void UnityTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Storage-Prozessoren", sub => sub.Table(["SP", "Modell", "Seriennummer", "Arbeitsspeicher", "Zustand"],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "memory", "status"))));
        AddIfFilled(s, "Gehäuse", sub => sub.Table(["Gehäuse", "Art", "Modell", "Seriennummer", "Teilenummer", "Zustand"],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial", "part", "status"))));
        AddIfFilled(s, "Hardware", sub => sub.Table(["Komponente", "Art", "Modell", "Seriennummer", "Zustand"],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "status"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk", "Klasse", "Größe", "U/min", "Firmware", "Pool", "Modell", "Seriennummer", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "rpm", "firmware", "pool", "model", "serial", "status"))));
        AddIfFilled(s, "Pools", sub => sub.Table(["Pool", "RAID", "Größe", "Belegt", "Frei", "Belegt %", "Zugesagt", "Zustand"],
            Rows(d, "pools").Select(p => Cells(p, "name", "raid", "size", "used", "free", "usedPercent", "subscribed", "status"))));
        AddIfFilled(s, "LUNs", sub => sub.Table(["LUN", "Pool", "Größe", "Belegt", "Belegt %", "Thin", "WWN", "Snapshot-Zeitplan", "Replikationsziel", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "thin", "wwn", "snapshotPolicy", "replicationTarget", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Betriebssystem", "Initiatoren", "Zustand"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "type", "ids", "status"))));
        AddIfFilled(s, "Zuordnungen (LUN-Zugriff)", sub => sub.Table(["LUN", "Host", "LUN-Nummer (HLU)"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, "NAS-Server", sub => sub.Table(["NAS-Server", "SP", "Pool", "Replikationsziel", "Zustand"],
            Rows(d, "svms").Select(v => Cells(v, "name", "sp", "pool", "replicationTarget", "status"))));
        AddIfFilled(s, "Dateisysteme", sub => sub.Table(["Dateisystem", "NAS-Server", "Pool", "Größe", "Belegt", "Belegt %", "Zustand"],
            Rows(d, "filesystems").Select(f => Cells(f, "name", "svm", "pool", "size", "used", "usedPercent", "status"))));
        AddIfFilled(s, "SMB-Freigaben", sub => sub.Table(["Freigabe", "Dateisystem", "Pfad", "ABE", "Verschlüsselung", "Dauerhaft verfügbar", "Beschreibung"],
            Rows(d, "shares").Select(x => Cells(x, "name", "filesystem", "path", "abe", "encryption", "ca", "comment"))));
        AddIfFilled(s, "NFS-Exporte", sub => sub.Table(["Export", "Dateisystem", "Pfad", "Standardzugriff", "Sicherheit"],
            Rows(d, "exports").Select(x => Cells(x, "name", "filesystem", "path", "defaultAccess", "security"))));
        AddIfFilled(s, "Replikation", sub => sub.Table(["Sitzung", "Partnersystem", "Rolle", "Letzte Synchronisation", "Zustand"],
            Rows(d, "replication").Select(r => Cells(r, "name", "partner", "role", "lastSync", "status"))));
        AddIfFilled(s, "Netzwerkadressen", sub => sub.Table(["Name", "Adresse", "Gateway", "VLAN", "Verwendung", "Gehört zu"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "gateway", "vlan", "services", "owner"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["SP", "Port", "Art", "Geschwindigkeit", "MTU", "WWN", "Verbindung", "Zustand"],
            Rows(d, "ports").Select(x => Cells(x, "node", "name", "type", "speed", "mtu", "wwn", "link", "status"))));
        AddIfFilled(s, "Konten", sub => sub.Table(["Konto", "Rolle"], Rows(d, "accounts").Select(x => Cells(x, "name", "role"))));
        AddIfFilled(s, "Lizenzen", sub => sub.Table(["Lizenz", "Installiert", "Gültig", "Ablauf"],
            Rows(d, "licenses").Select(x => Cells(x, "name", "installed", "valid", "expiry"))));
        AddIfFilled(s, "Alarme (aktiv, Fehler und schlimmer)", sub => sub.Table(["Zeit", "Stufe", "Meldung", "Bestätigt"],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Shorten(Str(e, "text") ?? ""),
                Str(e, "acknowledged") ?? ""])));
    }

    /// <summary>Tabellen eines HPE 3PAR/Primera/Alletra mit dessen Begriffen (CPGs, VLUNs, Remote Copy).</summary>
    private static void HpeTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "CPGs (Common Provisioning Groups)", sub => sub.Table(["CPG", "Domäne", "Größe", "Belegt", "Frei", "Belegt %", "Volumes", "Zustand"],
            Rows(d, "pools").Select(p => Cells(p, "name", "domain", "size", "used", "free", "usedPercent", "volumes", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "CPG", "Art", "Größe", "Belegt", "Belegt %", "WWN", "Datenreduktion", "Remote-Copy-Gruppe", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "type", "size", "used", "usedPercent", "wwn", "efficiency", "replication", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Domäne", "Persona", "Betriebssystem", "Initiatoren", "CHAP"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "domain", "type", "os", "ids", "chap"))));
        AddIfFilled(s, "Host-Sets", sub => sub.Table(["Host-Set", "Domäne", "Mitglieder", "Kommentar"],
            Rows(d, "hostSets").Select(h => Cells(h, "name", "domain", "members", "comment"))));
        AddIfFilled(s, "Zuordnungen (VLUNs)", sub => sub.Table(["Volume", "Host bzw. Host-Set", "LUN", "Port", "Art"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun", "port", "type"))));
        AddIfFilled(s, "Ports", sub => sub.Table(["Port", "Bezeichnung", "Modus", "Verwendung", "Protokoll", "WWN", "Adresse", "Verbindung", "Failover"],
            Rows(d, "ports").Select(x => Cells(x, "name", "label", "mode", "type", "protocol", "wwn", "ip", "status", "failover"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk (Gehäuse:Einschub:Position)", "Typ", "Größe", "RPM (Systemwert)", "Modell", "Seriennummer", "Firmware", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "rpm", "model", "serial", "firmware", "status"))));
        AddIfFilled(s, "Remote-Copy-Ziele", sub => sub.Table(["Ziel", "Art", "Partnersystem", "Quorum", "Zustand"],
            Rows(d, "rcTargets").Select(x => Cells(x, "name", "type", "partner", "quorum", "status"))));
        AddIfFilled(s, "Remote-Copy-Gruppen", sub => sub.Table(["Gruppe", "Rolle", "Ziel", "Modus", "Volumes", "Letzte Synchronisation", "Zustand"],
            Rows(d, "replication").Select(r => Cells(r, "name", "role", "partner", "mode", "volumes", "lastSync", "status"))));
        AddIfFilled(s, "Remote-Copy-Verbindungen", sub => sub.Table(["Ziel", "Verbindung", "Adresse", "Port", "Zustand"],
            Rows(d, "rcLinks").Select(x => Cells(x, "target", "name", "address", "port", "status"))));
        AddIfFilled(s, "Lizenzen", sub => sub.Table(["Lizenz", "Ablauf"], Rows(d, "licenses").Select(x => Cells(x, "name", "expiry"))));
        AddIfFilled(s, "Konten", sub => sub.Table(["Konto", "Domäne: Rolle"], Rows(d, "accounts").Select(x => Cells(x, "name", "role"))));
        AddIfFilled(s, "Ereignisse (letzte 24 Stunden, Fatal bis Schwer)", sub => sub.Table(["Zeit", "Stufe", "Betroffen", "Meldung"],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Str(e, "node") ?? "",
                Shorten(Str(e, "text") ?? "")])));
    }

    /// <summary>Tabellen einer NetApp E-Series bzw. Lenovo DE mit SANtricity-Begriffen (Controller, Pools und Volume-Gruppen, Host-Gruppen).</summary>
    private static void SantricityTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Controller", sub => sub.Table(["Controller", "Modell", "Seriennummer", "Version", "Aktiv", "Zustand"],
            Rows(d, "controllers").Select(n => Cells(n, "name", "model", "serial", "version", "active", "status"))));
        AddIfFilled(s, "Gehäuse", sub => sub.Table(["Gehäuse", "Art", "Teilenummer", "Seriennummer"],
            Rows(d, "shelves").Select(x => Cells(x, "name", "type", "model", "serial"))));
        AddIfFilled(s, "Hardware", sub => sub.Table(["Komponente", "Art", "Teilenummer", "Seriennummer", "Zustand"],
            Rows(d, "hardware").Select(x => Cells(x, "name", "type", "model", "serial", "status"))));
        AddIfFilled(s, "Pools und Volume-Gruppen", sub => sub.Table(["Name", "Art", "RAID", "Medium", "Größe", "Belegt", "Frei", "Belegt %", "Zustand"],
            Rows(d, "pools").Select(p => Cells(p, "name", "type", "raid", "media", "size", "used", "free", "usedPercent", "status"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk (Gehäuse:Platz)", "Typ", "Größe", "Pool", "Verwendung", "Modell", "Seriennummer", "Firmware", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "pool", "usage", "model", "serial", "firmware", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Pool", "Größe", "Belegt", "Belegt %", "Thin", "RAID", "WWN", "Zugeordnet", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "pool", "size", "used", "usedPercent", "thin", "raid", "wwn", "mapped", "status"))));
        AddIfFilled(s, "Hosts", sub => sub.Table(["Host", "Host-Gruppe", "Host-Typ", "Host-Ports", "CHAP"],
            Rows(d, "hosts").Select(h => Cells(h, "name", "group", "type", "ids", "chap"))));
        AddIfFilled(s, "Host-Gruppen", sub => sub.Table(["Host-Gruppe", "Hosts"], Rows(d, "hostGroups").Select(g => Cells(g, "name", "members"))));
        AddIfFilled(s, "Zuordnungen (LUN-Mapping)", sub => sub.Table(["Volume", "Host bzw. Host-Gruppe", "LUN"],
            Rows(d, "mappings").Select(m => Cells(m, "volume", "host", "lun"))));
        AddIfFilled(s, "Verwaltungsanschlüsse", sub => sub.Table(["Anschluss", "Adresse", "Vergabe", "Verbindung"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "ip", "mode", "status"))));
        AddIfFilled(s, "Spiegelung", sub => sub.Table(["Gruppe bzw. Volume", "Art", "Rolle", "Partner", "Zustand"],
            Rows(d, "replication").Select(r => Cells(r, "name", "mode", "role", "partner", "status"))));
    }

    /// <summary>Tabellen eines Synology-NAS mit DSM-Begriffen (Speicherpools, freigegebene Ordner, Pakete, Hyper Backup).</summary>
    private static void SynologyTables(Section s, JsonNode d)
    {
        AddIfFilled(s, "Speicherpools", sub => sub.Table(["Speicherpool", "RAID", "Größe", "Belegt", "Belegt %", "Laufwerke", "Zustand"],
            Rows(d, "pools").Select(p => Cells(p, "name", "raid", "size", "used", "usedPercent", "disks", "status"))));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Pfad", "Speicherpool", "Dateisystem", "Größe", "Belegt", "Belegt %", "Zustand"],
            Rows(d, "volumes").Select(v => Cells(v, "name", "path", "pool", "type", "size", "used", "usedPercent", "status"))));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Laufwerk", "Typ", "Größe", "Modell", "Seriennummer", "Firmware", "Temperatur", "Zustand"],
            Rows(d, "disks").Select(x => Cells(x, "location", "type", "size", "model", "serial", "firmware", "temperature", "status"))));
        AddIfFilled(s, "Freigegebene Ordner", sub => sub.Table(["Ordner", "Volume", "Beschreibung", "Verborgen", "Verschlüsselt", "Papierkorb", "Kontingent", "Snapshots möglich"],
            Rows(d, "shares").Select(x => Cells(x, "name", "path", "comment", "hidden", "encryption", "recycleBin", "quota", "snapshots"))));
        AddIfFilled(s, "Lokale Benutzer", sub => sub.Table(["Benutzer", "Beschreibung", "Zustand"],
            Rows(d, "accounts").Select(x => Cells(x, "name", "comment", "state"))));
        AddIfFilled(s, "Lokale Gruppen", sub => sub.Table(["Gruppe", "Beschreibung"], Rows(d, "groups").Select(x => Cells(x, "name", "comment"))));
        AddIfFilled(s, "Netzwerkschnittstellen", sub => sub.Table(["Schnittstelle", "Art", "Adressen", "MAC"],
            Rows(d, "interfaces").Select(x => Cells(x, "name", "type", "ip", "mac"))));
        AddIfFilled(s, "Pakete", sub => sub.Table(["Paket", "Version"], Rows(d, "packages").Select(x => Cells(x, "name", "version"))));
        AddIfFilled(s, "Hyper-Backup-Aufträge", sub => sub.Table(["Auftrag", "Art", "Ziel", "Zustand"],
            Rows(d, "backups").Select(x => Cells(x, "name", "type", "target", "status"))));
    }

    private static List<string> Cells(JsonNode row, params string[] keys) => [.. keys.Select(k => Str(row, k) ?? "")];

    private static string? JoinParts(params string?[] parts) =>
        string.Join(" ", parts.Where(p => !string.IsNullOrEmpty(p))) is { Length: > 0 } s ? s : null;
}
