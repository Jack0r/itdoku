using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Abschnitt eines über die API gelesenen Speichersystems (NetApp ONTAP) im Kapitel Speichersysteme.</summary>
public static partial class DocumentBuilder
{
    private static Section StorageApiSystemSection(CollectorOutput o)
    {
        var d = o.Data["storageapi"]!;
        var sys = d["system"];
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
            ("Knoten", CountText(d, "controllers")),
            ("Laufwerke", CountText(d, "disks")),
            ("Volumes", CountText(d, "volumes")),
            ("Erkannt über", Str(d, "detectedBy")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        // Nur was das System selbst meldet (Zustände, Ereignisse); keine eigenen Schwellen.
        var problems = Rows(d, "problems").Select(p => p.ToString()).ToList();
        if (problems.Count > 0) s.Note("Vom System gemeldet: " + string.Join("; ", problems) + ".");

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

    private static List<string> Cells(JsonNode row, params string[] keys) => [.. keys.Select(k => Str(row, k) ?? "")];

    private static string? JoinParts(params string?[] parts) =>
        string.Join(" ", parts.Where(p => !string.IsNullOrEmpty(p))) is { Length: > 0 } s ? s : null;
}
