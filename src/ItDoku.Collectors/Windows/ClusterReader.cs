using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Failover cluster via CIM (root\MSCluster), queries only. Read once per cluster per run (see <see cref="WindowsCollector"/>),
/// no matter how many nodes are reachable. Mostly with SELECT * and subsequent selection of the fields: which properties exist
/// depends on the Windows version, and an unknown column in the SELECT would make the whole query fail. Exception resources:
/// their private properties (e.g. credentials of a cloud witness) are never queried.
/// </summary>
internal static class ClusterReader
{
    public const string Ns = @"root\MSCluster";

    /// <summary>Is the node part of a cluster? Without the namespace no hint and no failed attempt.</summary>
    public static bool IsInstalled(ICimReader cim) => CimNamespaces.Exists(cim, Ns);

    /// <summary>Name of the cluster (key for reading once); null if the feature is there but no cluster.</summary>
    public static string? ReadName(ICimReader cim)
    {
        var rows = cim.Query(Ns, "SELECT Name FROM MSCluster_Cluster");
        return rows.Count == 0 ? null : Text(rows[0], "Name");
    }

    /// <summary>
    /// The core (cluster, nodes) must succeed, otherwise it throws and the next node reads it. The other parts are separate
    /// sections: if one fails (e.g. a class that does not exist like this in this Windows version), only that one is missing,
    /// with a hint, not the whole chapter.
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

        await ctx.SectionAsync(Tr("Read cluster roles"), () =>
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
        await ctx.SectionAsync(Tr("Read cluster resources"), () =>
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

        await ctx.SectionAsync(Tr("Read cluster disks"), () =>
        {
            var resourceOwner = (resources ?? []).GroupBy(x => Text(x, "Name"), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => Text(g.First(), "OwnerNode"), StringComparer.OrdinalIgnoreCase);
            // CSV resource → path; the size is on the partition. If fields are missing (Windows version), the owner stays
            // empty.
            var csvOwners = cim.Query(Ns, "SELECT * FROM MSCluster_ClusterSharedVolume")
                .Select(v => (Path: Normalize(Text(v, "VolumeName")), Owner: resourceOwner.GetValueOrDefault(Text(v, "Name"))))
                .Where(v => v.Path.Length > 0)
                .GroupBy(v => v.Path, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First().Owner, StringComparer.OrdinalIgnoreCase);

            var volumes = new JsonArray();
            foreach (var p in cim.Query(Ns, "SELECT * FROM MSCluster_DiskPartition"))
            {
                var paths = new[] { Text(p, "Path") }.Concat(Strings(p.GetValueOrDefault("MountPoints"))).Select(Normalize).Where(x => x.Length > 0).ToList();
                // Match against the reported CSV paths first, the prefix of the CSV folder only as a fallback.
                var csvPath = paths.FirstOrDefault(csvOwners.ContainsKey)
                              ?? paths.FirstOrDefault(x => x.StartsWith(Normalize(root) + @"\", StringComparison.OrdinalIgnoreCase));
                volumes.Add(new JsonObject
                {
                    ["path"] = csvPath ?? paths.FirstOrDefault(),
                    ["label"] = Text(p, "VolumeLabel"),
                    ["fileSystem"] = Text(p, "FileSystem"),
                    ["sharedVolume"] = csvPath is not null,
                    // MSCluster_DiskPartition counts in MB.
                    ["sizeBytes"] = Megabytes(p.GetValueOrDefault("TotalSize")),
                    ["freeBytes"] = Megabytes(p.GetValueOrDefault("FreeSpace")),
                    ["ownerNode"] = csvPath is not null ? csvOwners.GetValueOrDefault(csvPath) : null,
                });
            }
            result["volumes"] = volumes;
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read cluster networks"), () =>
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
        object?[] items => items.OfType<string>(), // also covers string[]
        _ => [],
    };

    private static string Normalize(string path) => path.Trim().TrimEnd('\\');

    private static JsonNode? Megabytes(object? value) =>
        decimal.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out var mb)
            ? JsonValue.Create(mb * 1024 * 1024)
            : null;
}
