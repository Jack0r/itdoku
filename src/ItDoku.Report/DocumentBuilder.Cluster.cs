using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Failover-Cluster (aus den Rohdaten des Windows-Collectors, einmal je Cluster gelesen).</summary>
public static partial class DocumentBuilder
{

    private static Section? ClusterSection(List<CollectorOutput> windows)
    {
        var members = windows.Where(o => Str(o.Data, "clusterName") is not null).ToList();
        if (members.Count == 0) return null;
        var section = new Section("Failover-Cluster");
        foreach (var group in members.GroupBy(o => Str(o.Data, "clusterName")!, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var s = section.Sub($"Cluster {group.Key}");
            var c = Best(group, "cluster");
            if (c is null)
            {
                s.Note("Der Cluster konnte von keinem Knoten gelesen werden (siehe Hinweise zur Abfrage beim jeweiligen Server).");
                continue;
            }
            AddCluster(s, c);
        }
        return section;
    }

    private static void AddCluster(Section s, JsonNode c)
    {
        var resources = Rows(c, "resources").ToList();
        var witness = resources.FirstOrDefault(r => (Str(r, "type") ?? "").Contains("Witness", StringComparison.OrdinalIgnoreCase));
        s.KeyValues(
            ("Name", Str(c, "fqdn") ?? Str(c, "name")),
            ("Funktionsebene", ClusterLevel(Num(c, "functionalLevel"))),
            ("Quorum", Str(c, "quorumType")),
            ("Zeuge", witness is null ? Str(c, "quorumPath") : $"{Str(witness, "name")} ({Str(witness, "type")}, {ResourceState(Num(witness, "state"))})"),
            ("Dynamisches Quorum", YesNo(Bool(c, "dynamicQuorum") ?? NumBool(c, "dynamicQuorum"))),
            ("Storage Spaces Direct", YesNo(Bool(c, "storageSpacesDirect") ?? NumBool(c, "storageSpacesDirect"))));

        var nodes = Rows(c, "nodes").ToList();
        s.Sub("Knoten").Table(["Knoten", "Zustand", "Stimme", "Build"],
            nodes.Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", NodeState(Num(n, "state")),
                Num(n, "nodeWeight") is { } w ? (w > 0 ? "ja" : "nein") + (Num(n, "dynamicWeight") is 0 && w > 0 ? " (dynamisch entzogen)" : "") : "",
                Str(n, "buildNumber") ?? "",
            ]));
        var down = nodes.Where(n => Num(n, "state") is { } st && st != 0).Select(n => $"{Str(n, "name")} ({NodeState(Num(n, "state"))})").ToList();
        if (down.Count > 0) s.Note($"Nicht aktive Knoten: {string.Join(", ", down)}.");

        // Kerngruppen (Clustergruppe, verfügbarer Speicher, CSV- und Pool-Gruppen, Typ 1 bis 5) sind keine Rollen,
        // auch wenn eine Windows-Version sie nicht als IsCore kennzeichnet.
        var roles = Rows(c, "groups").Where(g => Bool(g, "isCore") != true && Num(g, "type") is not (>= 1 and <= 5)).ToList();
        var roleSection = s.Sub("Rollen");
        if (roles.Count == 0)
            roleSection.Paragraph("Keine Clusterrollen.");
        roleSection.Table(["Rolle", "Typ", "Besitzerknoten", "Zustand"],
            roles.Select(g => (IReadOnlyList<string>)[Str(g, "name") ?? "", GroupType(Num(g, "type")), Str(g, "ownerNode") ?? "", GroupState(Num(g, "state"))]));
        var notOnline = roles.Where(g => Num(g, "state") is { } st && st != 0).Select(g => $"{Str(g, "name")} ({GroupState(Num(g, "state"))})").ToList();
        if (notOnline.Count > 0) roleSection.Note($"Rollen nicht online: {string.Join(", ", notOnline)}.");
        var failed = resources.Where(r => Num(r, "state") == 4).ToList();
        roleSection.Table(["Ressource", "Typ", "Rolle", "Knoten"],
            failed.Select(r => (IReadOnlyList<string>)[Str(r, "name") ?? "", Str(r, "type") ?? "", Str(r, "ownerGroup") ?? "", Str(r, "ownerNode") ?? ""]),
            "Fehlgeschlagene Ressourcen");

        var volumes = Rows(c, "volumes").OrderBy(v => Bool(v, "sharedVolume") == true ? 0 : 1).ThenBy(v => Str(v, "path"), StringComparer.OrdinalIgnoreCase).ToList();
        var storage = s.Sub("Clusterdatenträger");
        storage.Table(["Pfad", "Bezeichnung", "CSV", "Größe", "Frei", "Frei %", "Besitzerknoten"],
            volumes.Select(v => (IReadOnlyList<string>)
            [
                Str(v, "path") ?? "", Str(v, "label") ?? "", YesNo(Bool(v, "sharedVolume")),
                Bytes(Num(v, "sizeBytes")), Bytes(Num(v, "freeBytes")), Percent(Num(v, "freeBytes"), Num(v, "sizeBytes")), Str(v, "ownerNode") ?? "",
            ]));
        var low = volumes.Where(v => IsLow(Num(v, "freeBytes"), Num(v, "sizeBytes"))).ToList();
        if (low.Count > 0)
            storage.Note($"Weniger als {LowFreePercent:0} % frei: {string.Join(", ", low.Select(v => Str(v, "path")))}."
                         + (low.Any(v => Bool(v, "sharedVolume") == true) ? " Volle CSVs halten VMs an." : ""));

        s.Sub("Clusternetzwerke").Table(["Netzwerk", "Aufgabe", "Adresse", "Zustand"],
            Rows(c, "networks").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", NetworkRole(Num(n, "role")),
                Str(n, "address") is { } a ? $"{a} / {Str(n, "addressMask")}" : "", NetworkState(Num(n, "state")),
            ]));
    }


    private static bool? NumBool(JsonNode? node, string key) => Num(node, key) switch { null => null, 0 => false, _ => true };

    private static string ClusterLevel(decimal? v) => v switch
    {
        8 => "Windows Server 2012 R2",
        9 => "Windows Server 2016",
        10 => "Windows Server 2019",
        11 => "Windows Server 2022",
        12 => "Windows Server 2025",
        null => "",
        _ => v.Value.ToString(CultureInfo.InvariantCulture),
    };

    private static string NodeState(decimal? v) => v switch
    {
        0 => "aktiv", 1 => "ausgefallen", 2 => "angehalten", 3 => "tritt bei", null => "", _ => "unbekannt",
    };

    private static string GroupState(decimal? v) => v switch
    {
        0 => "online", 1 => "offline", 2 => "fehlgeschlagen", 3 => "teilweise online", 4 => "ausstehend", null => "", _ => "unbekannt",
    };

    private static string ResourceState(decimal? v) => v switch
    {
        2 => "online", 3 => "offline", 4 => "fehlgeschlagen", 1 => "wird gestartet", >= 128 => "ausstehend", null => "", _ => "unbekannt",
    };

    private static string GroupType(decimal? v) => v switch
    {
        100 => "Dateiserver",
        102 => "DHCP-Server",
        103 => "DTC",
        107 => "Generische Anwendung",
        108 => "Generischer Dienst",
        111 => "Virtuelle Maschine",
        114 => "Dateiserver mit horizontaler Skalierung",
        115 => "Hyper-V-Replikatbroker",
        117 => "Clusterfähiges Aktualisieren",
        119 => "Speicherreplikat",
        null => "",
        _ => $"Typ {v.Value.ToString(CultureInfo.InvariantCulture)}",
    };

    private static string NetworkRole(decimal? v) => v switch
    {
        0 => "nicht vom Cluster genutzt", 1 => "nur Cluster", 2 => "nur Clients", 3 => "Cluster und Clients", null => "", _ => "unbekannt",
    };

    private static string NetworkState(decimal? v) => v switch
    {
        3 => "aktiv", 2 => "getrennt", 1 => "ausgefallen", 0 => "nicht verfügbar", null => "", _ => "unbekannt",
    };
}
