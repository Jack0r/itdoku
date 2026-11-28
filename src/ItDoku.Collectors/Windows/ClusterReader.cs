using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Failover-Cluster über CIM (root\MSCluster), nur Abfragen. Gelesen wird je Lauf einmal je Cluster
/// (siehe <see cref="WindowsCollector"/>), egal wie viele Knoten erreichbar sind.
/// Meist mit SELECT * und anschließender Auswahl der Felder: Welche Eigenschaften es gibt, hängt von
/// der Windows-Version ab, und eine unbekannte Spalte im SELECT ließe die ganze Abfrage scheitern.
/// Ausnahme Ressourcen: deren private Eigenschaften (z. B. Zugangsdaten eines Cloud-Zeugen) werden nie abgefragt.
/// </summary>
internal static class ClusterReader
{
    public const string Ns = @"root\MSCluster";

    /// <summary>Ist der Knoten Teil eines Clusters? Ohne Namespace kein Hinweis und kein Fehlversuch.</summary>
    public static bool IsInstalled(ICimReader cim) => CimNamespaces.Exists(cim, Ns);

    /// <summary>Name des Clusters (Schlüssel für das einmalige Lesen); null, wenn das Feature da ist, aber kein Cluster.</summary>
    public static string? ReadName(ICimReader cim)
    {
        var rows = cim.Query(Ns, "SELECT Name FROM MSCluster_Cluster");
        return rows.Count == 0 ? null : Text(rows[0], "Name");
    }

    /// <summary>
    /// Kern (Cluster, Knoten) muss gelingen, sonst wirft es und der nächste Knoten liest nach.
    /// Die übrigen Teile sind eigene Abschnitte: Scheitert einer (z. B. eine Klasse, die es in dieser
    /// Windows-Version so nicht gibt), fehlt nur er, mit Hinweis, und nicht das ganze Kapitel.
    /// </summary>
    public static async Task<JsonObject> ReadAsync(ICimReader cim, CollectContext ctx)
    {
        var cluster = cim.Query(Ns, "SELECT * FROM MSCluster_Cluster");
        var c = cluster.Count > 0 ? cluster[0] : new Dictionary<string, object?>();
        var root = Text(c, "SharedVolumesRoot") is { Length: > 0 } r ? r : @"C:\ClusterStorage";
        var result = new JsonObject
        {
            ["name"] = Text(c, "Name"),
            ["fqdn"] = JsonConvert.ToNode(c.GetValueOrDefault("Fqdn")),
            ["functionalLevel"] = JsonConvert.ToNode(c.GetValueOrDefault("ClusterFunctionalLevel")),
            ["quorumType"] = JsonConvert.ToNode(c.GetValueOrDefault("QuorumType")),
            ["quorumPath"] = JsonConvert.ToNode(c.GetValueOrDefault("QuorumPath")),
            ["dynamicQuorum"] = JsonConvert.ToNode(c.GetValueOrDefault("DynamicQuorumEnabled")),
            ["storageSpacesDirect"] = JsonConvert.ToNode(c.GetValueOrDefault("S2DEnabled")),
            ["sharedVolumesRoot"] = root,
            ["nodes"] = Array(cim.Query(Ns, "SELECT * FROM MSCluster_Node"), n => new JsonObject
            {
                ["name"] = Text(n, "Name"),
                ["state"] = JsonConvert.ToNode(n.GetValueOrDefault("State")),
                ["nodeWeight"] = JsonConvert.ToNode(n.GetValueOrDefault("NodeWeight")),
                ["dynamicWeight"] = JsonConvert.ToNode(n.GetValueOrDefault("DynamicWeight")),
                ["drainStatus"] = JsonConvert.ToNode(n.GetValueOrDefault("NodeDrainStatus")),
                ["buildNumber"] = JsonConvert.ToNode(n.GetValueOrDefault("BuildNumber")),
            }),
        };

        await ctx.SectionAsync("Cluster-Rollen lesen", () =>
        {
            result["groups"] = Array(cim.Query(Ns, "SELECT * FROM MSCluster_ResourceGroup"), g => new JsonObject
            {
                ["name"] = Text(g, "Name"),
                ["type"] = JsonConvert.ToNode(g.GetValueOrDefault("GroupType")),
                ["ownerNode"] = JsonConvert.ToNode(g.GetValueOrDefault("OwnerNode")),
                ["state"] = JsonConvert.ToNode(g.GetValueOrDefault("State")),
                ["isCore"] = JsonConvert.ToNode(g.GetValueOrDefault("IsCore")),
            });
        }).ConfigureAwait(false);

        List<IReadOnlyDictionary<string, object?>>? resources = null;
        await ctx.SectionAsync("Cluster-Ressourcen lesen", () =>
        {
            resources = [.. cim.Query(Ns, "SELECT Name, Type, State, OwnerGroup, OwnerNode, IsCoreResource FROM MSCluster_Resource")];
            result["resources"] = Array(resources, x => new JsonObject
            {
                ["name"] = Text(x, "Name"),
                ["type"] = Text(x, "Type"),
                ["state"] = JsonConvert.ToNode(x.GetValueOrDefault("State")),
                ["ownerGroup"] = JsonConvert.ToNode(x.GetValueOrDefault("OwnerGroup")),
                ["ownerNode"] = JsonConvert.ToNode(x.GetValueOrDefault("OwnerNode")),
                ["isCore"] = JsonConvert.ToNode(x.GetValueOrDefault("IsCoreResource")),
            });
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Cluster-Datenträger lesen", () =>
        {
            var resourceOwner = (resources ?? []).GroupBy(x => Text(x, "Name"), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => Text(g.First(), "OwnerNode"), StringComparer.OrdinalIgnoreCase);
            // CSV-Ressource → Pfad; die Größe steht an der Partition. Fehlen Felder (Windows-Version), bleibt der Besitzer leer.
            var csvOwners = cim.Query(Ns, "SELECT * FROM MSCluster_ClusterSharedVolume")
                .Select(v => (Path: Normalize(Text(v, "VolumeName")), Owner: resourceOwner.GetValueOrDefault(Text(v, "Name"))))
                .Where(v => v.Path.Length > 0)
                .GroupBy(v => v.Path, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First().Owner, StringComparer.OrdinalIgnoreCase);

            var volumes = new JsonArray();
            foreach (var p in cim.Query(Ns, "SELECT * FROM MSCluster_DiskPartition"))
            {
                var paths = new[] { Text(p, "Path") }.Concat(Strings(p.GetValueOrDefault("MountPoints"))).Select(Normalize).Where(x => x.Length > 0).ToList();
                // Zuerst gegen die gemeldeten CSV-Pfade abgleichen, das Präfix des CSV-Ordners nur als Rückfall.
                var csvPath = paths.FirstOrDefault(csvOwners.ContainsKey)
                              ?? paths.FirstOrDefault(x => x.StartsWith(Normalize(root) + @"\", StringComparison.OrdinalIgnoreCase));
                volumes.Add(new JsonObject
                {
                    ["path"] = csvPath ?? paths.FirstOrDefault(),
                    ["label"] = Text(p, "VolumeLabel"),
                    ["fileSystem"] = Text(p, "FileSystem"),
                    ["sharedVolume"] = csvPath is not null,
                    // MSCluster_DiskPartition zählt in MB.
                    ["sizeBytes"] = Megabytes(p.GetValueOrDefault("TotalSize")),
                    ["freeBytes"] = Megabytes(p.GetValueOrDefault("FreeSpace")),
                    ["ownerNode"] = csvPath is not null ? csvOwners.GetValueOrDefault(csvPath) : null,
                });
            }
            result["volumes"] = volumes;
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Cluster-Netzwerke lesen", () =>
        {
            result["networks"] = Array(cim.Query(Ns, "SELECT * FROM MSCluster_Network"), n => new JsonObject
            {
                ["name"] = Text(n, "Name"),
                ["role"] = JsonConvert.ToNode(n.GetValueOrDefault("Role")),
                ["address"] = JsonConvert.ToNode(n.GetValueOrDefault("Address")),
                ["addressMask"] = JsonConvert.ToNode(n.GetValueOrDefault("AddressMask")),
                ["state"] = JsonConvert.ToNode(n.GetValueOrDefault("State")),
                ["metric"] = JsonConvert.ToNode(n.GetValueOrDefault("Metric")),
            });
        }).ConfigureAwait(false);
        return result;
    }

    private static JsonArray Array(IEnumerable<IReadOnlyDictionary<string, object?>> rows, Func<IReadOnlyDictionary<string, object?>, JsonObject> map) =>
        new(rows.OrderBy(r => Text(r, "Name"), StringComparer.OrdinalIgnoreCase).Select(r => (JsonNode?)map(r)).ToArray());

    private static string Text(IReadOnlyDictionary<string, object?> row, string key) =>
        Convert.ToString(row.GetValueOrDefault(key), CultureInfo.InvariantCulture) ?? "";

    private static IEnumerable<string> Strings(object? value) => value switch
    {
        string s => [s],
        object?[] items => items.OfType<string>(), // deckt auch string[] ab
        _ => [],
    };

    private static string Normalize(string path) => path.Trim().TrimEnd('\\');

    private static JsonNode? Megabytes(object? value) =>
        decimal.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out var mb)
            ? JsonValue.Create(mb * 1024 * 1024)
            : null;
}
