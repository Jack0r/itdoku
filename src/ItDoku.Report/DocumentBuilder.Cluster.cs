using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Failover cluster chapter (from the raw data of the Windows collector, read once per cluster).</summary>
public static partial class DocumentBuilder
{

    private static Section? ClusterSection(List<CollectorOutput> windows)
    {
        var members = windows.Where(o => Str(o.Data, "clusterName") is not null).ToList();
        if (members.Count == 0) return null;
        var section = new Section(Tr("Failover cluster"));
        foreach (var group in members.GroupBy(o => Str(o.Data, "clusterName")!, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var s = section.Sub($"Cluster {group.Key}");
            var c = Best(group, "cluster");
            if (c is null)
            {
                s.Note(Tr("The cluster could not be read from any node (see the query notes of the respective server)."));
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
            (Tr("Functional level"), ClusterLevel(Num(c, "functionalLevel"))),
            ("Quorum", Str(c, "quorumType")),
            (Tr("Witness"), witness is null ? Str(c, "quorumPath") : $"{Str(witness, "name")} ({Str(witness, "type")}, {ResourceState(Num(witness, "state"))})"),
            (Tr("Dynamic quorum"), YesNo(Bool(c, "dynamicQuorum") ?? NumBool(c, "dynamicQuorum"))),
            ("Storage Spaces Direct", YesNo(Bool(c, "storageSpacesDirect") ?? NumBool(c, "storageSpacesDirect"))));

        var nodes = Rows(c, "nodes").ToList();
        s.Sub(Tr("Node")).Table([Tr("Node"), Tr("State"), Tr("Vote"), "Build"],
            nodes.Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", NodeState(Num(n, "state")),
                Num(n, "nodeWeight") is { } w ? (w > 0 ? Tr("yes") : Tr("no")) + (Num(n, "dynamicWeight") is 0 && w > 0 ? Tr(" (dynamically removed)") : "") : "",
                Str(n, "buildNumber") ?? "",
            ]));
        var down = nodes.Where(n => Num(n, "state") is { } st && st != 0).Select(n => $"{Str(n, "name")} ({NodeState(Num(n, "state"))})").ToList();
        if (down.Count > 0) s.Note(Tr($"Inactive nodes: {string.Join(", ", down)}."));

        // Core groups (cluster group, available storage, CSV and pool groups, type 1 to 5) are not roles,
        // even if a Windows version does not mark them as IsCore.
        var roles = Rows(c, "groups").Where(g => Bool(g, "isCore") != true && Num(g, "type") is not (>= 1 and <= 5)).ToList();
        var roleSection = s.Sub(Tr("Roles"));
        if (roles.Count == 0)
            roleSection.Paragraph(Tr("No cluster roles."));
        roleSection.Table([Tr("Role"), Tr("Type"), Tr("Owner node"), Tr("State")],
            roles.Select(g => (IReadOnlyList<string>)[Str(g, "name") ?? "", GroupType(Num(g, "type")), Str(g, "ownerNode") ?? "", GroupState(Num(g, "state"))]));
        var notOnline = roles.Where(g => Num(g, "state") is { } st && st != 0).Select(g => $"{Str(g, "name")} ({GroupState(Num(g, "state"))})").ToList();
        if (notOnline.Count > 0) roleSection.Note(Tr($"Roles not online: {string.Join(", ", notOnline)}."));
        var failed = resources.Where(r => Num(r, "state") == 4).ToList();
        roleSection.Table([Tr("Resource"), Tr("Type"), Tr("Role"), Tr("Node")],
            failed.Select(r => (IReadOnlyList<string>)[Str(r, "name") ?? "", Str(r, "type") ?? "", Str(r, "ownerGroup") ?? "", Str(r, "ownerNode") ?? ""]),
            Tr("Failed resources"));

        var volumes = Rows(c, "volumes").OrderBy(v => Bool(v, "sharedVolume") == true ? 0 : 1).ThenBy(v => Str(v, "path"), StringComparer.OrdinalIgnoreCase).ToList();
        var storage = s.Sub(Tr("Cluster disks"));
        storage.Table([Tr("Path"), Tr("Label"), "CSV", Tr("Size"), Tr("Free"), Tr("Free %"), Tr("Owner node")],
            volumes.Select(v => (IReadOnlyList<string>)
            [
                Str(v, "path") ?? "", Str(v, "label") ?? "", YesNo(Bool(v, "sharedVolume")),
                Bytes(Num(v, "sizeBytes")), Bytes(Num(v, "freeBytes")), Percent(Num(v, "freeBytes"), Num(v, "sizeBytes")), Str(v, "ownerNode") ?? "",
            ]));
        var low = volumes.Where(v => IsLow(Num(v, "freeBytes"), Num(v, "sizeBytes"))).ToList();
        if (low.Count > 0)
            storage.Note(Tr($"Less than {LowFreePercent:0}% free: {string.Join(", ", low.Select(v => Str(v, "path")))}.{(low.Any(v => Bool(v, "sharedVolume") == true) ? Tr(" Full CSVs pause VMs.") : "")}"));

        s.Sub(Tr("Cluster networks")).Table([Tr("Network"), Tr("Used for"), Tr("Address"), Tr("State")],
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
        0 => Tr("active"), 1 => Tr("down"), 2 => Tr("paused"), 3 => Tr("joining"), null => "", _ => Tr("unknown"),
    };

    private static string GroupState(decimal? v) => v switch
    {
        0 => "online", 1 => "offline", 2 => Tr("failed"), 3 => Tr("partially online"), 4 => Tr("pending"), null => "", _ => Tr("unknown"),
    };

    private static string ResourceState(decimal? v) => v switch
    {
        2 => "online", 3 => "offline", 4 => Tr("failed"), 1 => Tr("being started"), >= 128 => Tr("pending"), null => "", _ => Tr("unknown"),
    };

    private static string GroupType(decimal? v) => v switch
    {
        100 => Tr("File server"),
        102 => Tr("DHCP server"),
        103 => "DTC",
        107 => Tr("Generic application"),
        108 => Tr("Generic service"),
        111 => Tr("Virtual machine"),
        114 => Tr("Scale-out file server"),
        115 => Tr("Hyper-V replica broker"),
        117 => Tr("Cluster-aware updating"),
        119 => Tr("Storage replica"),
        null => "",
        _ => Tr($"Type {v.Value.ToString(CultureInfo.InvariantCulture)}"),
    };

    private static string NetworkRole(decimal? v) => v switch
    {
        0 => Tr("not used by the cluster"), 1 => Tr("cluster only"), 2 => Tr("clients only"), 3 => Tr("cluster and clients"), null => "", _ => Tr("unknown"),
    };

    private static string NetworkState(decimal? v) => v switch
    {
        3 => Tr("active"), 2 => Tr("disconnected"), 1 => Tr("down"), 0 => Tr("not available"), null => "", _ => Tr("unknown"),
    };
}
