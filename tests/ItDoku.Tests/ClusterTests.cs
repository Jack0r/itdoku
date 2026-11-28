using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Transports;
using static ItDoku.Tests.WindowsDetailsTests;

namespace ItDoku.Tests;

/// <summary>
/// Failover-Cluster mit Beispieldaten (anonymisiert, „ZZZ QA“). Einen echten Cluster gibt es auf dem
/// Entwicklungsrechner nicht; die Attrappe prüft jede Abfrage wie SafeCim.
/// </summary>
public sealed class ClusterTests
{
    private const string Ns = @"root\MSCluster";

    /// <summary>Zwei Knoten (einer angehalten), zwei VM-Rollen (eine fehlgeschlagen), zwei CSVs (eines fast voll), ein Zeuge.</summary>
    private static FakeCim Cluster(string name = "zzzqa-clu")
    {
        var cim = new FakeCim();
        cim.Answer("root", "__NAMESPACE", Row(("Name", "MSCluster")));
        cim.Answer(Ns, "MSCluster_Cluster", Row(("Name", name), ("Fqdn", name + ".zzzqa.local"), ("QuorumType", "NodeAndFileShareMajority"),
            ("QuorumPath", @"\\zzzqa-fs\witness"), ("DynamicQuorumEnabled", 1u), ("ClusterFunctionalLevel", 11u), ("S2DEnabled", 0u),
            ("SharedVolumesRoot", @"C:\ClusterStorage"), ("SecurityDescriptor", new byte[] { 1, 2, 3 })));
        cim.Answer(Ns, "MSCluster_Node",
            Row(("Name", "ZZZQA-HV01"), ("State", 0), ("NodeWeight", 1u), ("DynamicWeight", 1u), ("BuildNumber", 20348u)),
            Row(("Name", "ZZZQA-HV02"), ("State", 2), ("NodeWeight", 1u), ("DynamicWeight", 0u), ("BuildNumber", 20348u)));
        cim.Answer(Ns, "MSCluster_ResourceGroup",
            Row(("Name", "Cluster Group"), ("GroupType", 1u), ("OwnerNode", "ZZZQA-HV01"), ("State", 0), ("IsCore", true)),
            Row(("Name", "ZZZQA-VM-DC"), ("GroupType", 111u), ("OwnerNode", "ZZZQA-HV01"), ("State", 0), ("IsCore", false)),
            Row(("Name", "ZZZQA-VM-APP"), ("GroupType", 111u), ("OwnerNode", "ZZZQA-HV02"), ("State", 2), ("IsCore", false)));
        cim.Answer(Ns, "MSCluster_Resource",
            Row(("Name", "File Share Witness"), ("Type", "File Share Witness"), ("State", 2), ("OwnerGroup", "Cluster Group"), ("OwnerNode", "ZZZQA-HV01"), ("IsCoreResource", true)),
            Row(("Name", "Cluster Disk 1"), ("Type", "Physical Disk"), ("State", 2), ("OwnerGroup", "{csv}"), ("OwnerNode", "ZZZQA-HV01"), ("IsCoreResource", false)),
            Row(("Name", "Cluster Disk 2"), ("Type", "Physical Disk"), ("State", 2), ("OwnerGroup", "{csv}"), ("OwnerNode", "ZZZQA-HV02"), ("IsCoreResource", false)),
            Row(("Name", "Virtual Machine ZZZQA-VM-APP"), ("Type", "Virtual Machine"), ("State", 4), ("OwnerGroup", "ZZZQA-VM-APP"), ("OwnerNode", "ZZZQA-HV02"), ("IsCoreResource", false)));
        cim.Answer(Ns, "MSCluster_ClusterSharedVolume",
            Row(("Name", "Cluster Disk 1"), ("VolumeName", @"C:\ClusterStorage\Volume1\")),
            Row(("Name", "Cluster Disk 2"), ("VolumeName", @"C:\ClusterStorage\Volume2")));
        cim.Answer(Ns, "MSCluster_DiskPartition",
            Row(("Path", @"\\?\Volume{aaaa}"), ("MountPoints", new object?[] { @"C:\ClusterStorage\Volume1" }), ("VolumeLabel", "CSV1"), ("FileSystem", "CSVFS"), ("TotalSize", 1048576u), ("FreeSpace", 524288u)),
            Row(("Path", @"C:\ClusterStorage\Volume2\"), ("VolumeLabel", "CSV2"), ("FileSystem", "CSVFS"), ("TotalSize", 1048576u), ("FreeSpace", 51200u)),
            Row(("Path", "Q:"), ("VolumeLabel", "Quorum"), ("FileSystem", "NTFS"), ("TotalSize", 1024u), ("FreeSpace", 1000u)));
        cim.Answer(Ns, "MSCluster_Network",
            Row(("Name", "Cluster Network 1"), ("Role", 3u), ("Address", "10.0.0.0"), ("AddressMask", "255.255.255.0"), ("State", 3)),
            Row(("Name", "Cluster Network 2"), ("Role", 1u), ("Address", "192.168.100.0"), ("AddressMask", "255.255.255.0"), ("State", 1)));
        return cim;
    }

    private static CollectContext Context(CollectorOutput output, RunShared? shared = null)
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        return new CollectContext(new Target { Address = output.Target }, null, transport, output, _ => { }, TestContext.Current.CancellationToken, null, shared);
    }

    private static CollectorOutput Output(string target) => new() { Collector = "windows", Target = target };

    private static JsonObject Read(FakeCim cim, CollectorOutput? output = null) =>
        ClusterReader.ReadAsync(cim, Context(output ?? Output("zzzqa-hv01"))).GetAwaiter().GetResult();

    [Fact]
    public void Cluster_is_read_with_nodes_roles_volumes_and_networks()
    {
        var cim = Cluster();
        var c = Read(cim);

        Assert.Equal("zzzqa-clu.zzzqa.local", (string?)c["fqdn"]);
        Assert.Equal(["ZZZQA-HV01", "ZZZQA-HV02"], c["nodes"]!.AsArray().Select(n => (string?)n!["name"]));
        Assert.Equal(3, c["groups"]!.AsArray().Count);
        var volumes = c["volumes"]!.AsArray();
        var csv1 = volumes.Single(v => (string?)v!["path"] == @"C:\ClusterStorage\Volume1")!;
        Assert.True((bool?)csv1["sharedVolume"]);
        Assert.Equal(1024m * 1024 * 1024 * 1024, (decimal?)csv1["sizeBytes"]); // 1 TB aus Megabyte
        Assert.Equal("ZZZQA-HV01", (string?)csv1["ownerNode"]);
        Assert.Equal("ZZZQA-HV02", (string?)volumes.Single(v => (string?)v!["path"] == @"C:\ClusterStorage\Volume2")!["ownerNode"]);
        // Gegenprobe: Ein gewöhnlicher Clusterdatenträger ist kein CSV und hat keinen CSV-Besitzer.
        var quorum = volumes.Single(v => (string?)v!["path"] == "Q:")!;
        Assert.False((bool?)quorum["sharedVolume"]);
        Assert.Null(quorum["ownerNode"]);
        // Nur ausgewählte Felder: kein Sicherheitsdeskriptor in den Rohdaten.
        Assert.DoesNotContain("SecurityDescriptor", c.ToJsonString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Private_resource_properties_are_never_queried()
    {
        // Private Eigenschaften enthalten z. B. Zugangsdaten eines Cloud-Zeugen: Ressourcen nur mit benannten Spalten.
        var cim = Cluster();
        Read(cim);
        var resourceQuery = Assert.Single(cim.Queries, q => q.Wql.Contains("FROM MSCluster_Resource ", StringComparison.Ordinal) || q.Wql.EndsWith("FROM MSCluster_Resource", StringComparison.Ordinal));
        Assert.DoesNotContain("*", resourceQuery.Wql, StringComparison.Ordinal);
        Assert.DoesNotContain("Private", resourceQuery.Wql, StringComparison.OrdinalIgnoreCase);
        // Gegenprobe: Die Erkennung oben findet die Abfrage überhaupt (andere Klassen nutzen SELECT *).
        Assert.Contains(cim.Queries, q => q.Wql == "SELECT * FROM MSCluster_Node");
    }

    [Fact]
    public async Task Cluster_is_read_once_per_run_by_the_first_node()
    {
        var shared = new RunShared();
        var first = Output("zzzqa-hv01");
        var second = Output("zzzqa-hv02");
        var cim1 = Cluster();
        var cim2 = Cluster();

        await WindowsCollector.ReadDetailsAsync(Context(first, shared), cim1, productType: 3, DateTimeOffset.Now);
        await WindowsCollector.ReadDetailsAsync(Context(second, shared), cim2, productType: 3, DateTimeOffset.Now);

        Assert.NotNull(first.Data["cluster"]);
        Assert.Null(second.Data["cluster"]);
        Assert.Equal("zzzqa-clu", (string?)second.Data["clusterName"]);
        Assert.DoesNotContain(cim2.Queries, q => q.Wql.Contains("MSCluster_Node", StringComparison.Ordinal));

        // Derselbe Cluster in anderer Schreibweise ist derselbe.
        var third = Output("zzzqa-hv03");
        await WindowsCollector.ReadDetailsAsync(Context(third, shared), Cluster("ZZZQA-CLU"), productType: 3, DateTimeOffset.Now);
        Assert.Null(third.Data["cluster"]);

        // Gegenprobe: ein anderer Cluster im selben Lauf wird eigens gelesen.
        var other = Output("zzzqa-hv11");
        await WindowsCollector.ReadDetailsAsync(Context(other, shared), Cluster("zzzqa-clu2"), productType: 3, DateTimeOffset.Now);
        Assert.NotNull(other.Data["cluster"]);
    }

    [Fact]
    public async Task Next_node_reads_the_cluster_when_the_first_fails()
    {
        var shared = new RunShared();
        var first = Output("zzzqa-hv01");
        var broken = Cluster();
        broken.Failures["MSCluster_Node"] = new InvalidOperationException("Zugriff verweigert");
        await WindowsCollector.ReadDetailsAsync(Context(first, shared), broken, productType: 3, DateTimeOffset.Now);
        Assert.Null(first.Data["cluster"]);
        Assert.Contains(first.Warnings, w => w.StartsWith("Failover-Cluster lesen: Zugriff verweigert", StringComparison.Ordinal));

        var second = Output("zzzqa-hv02");
        await WindowsCollector.ReadDetailsAsync(Context(second, shared), Cluster(), productType: 3, DateTimeOffset.Now);
        Assert.NotNull(second.Data["cluster"]);
    }

    [Fact]
    public async Task Failing_part_costs_only_that_part_and_is_not_read_again()
    {
        // Eine Teilabfrage (z. B. eine Klasse, die eine Windows-Version anders kennt) soll nicht das ganze Kapitel kosten.
        var shared = new RunShared();
        var first = Output("zzzqa-hv01");
        var cim = Cluster();
        cim.Failures["MSCluster_DiskPartition"] = new InvalidOperationException("Ungültige Klasse");
        await WindowsCollector.ReadDetailsAsync(Context(first, shared), cim, productType: 3, DateTimeOffset.Now);
        var c = first.Data["cluster"]!;
        Assert.Equal(2, c["nodes"]!.AsArray().Count);
        Assert.Equal(3, c["groups"]!.AsArray().Count);
        Assert.NotNull(c["networks"]);
        Assert.Null(c["volumes"]);
        Assert.Single(first.Warnings, w => w.StartsWith("Cluster-Datenträger lesen: Ungültige Klasse", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, first.Status);
        // Der Kern ist gelesen: Ein weiterer Knoten liest nicht erneut (sonst je Knoten derselbe Hinweis).
        var second = Output("zzzqa-hv02");
        await WindowsCollector.ReadDetailsAsync(Context(second, shared), Cluster(), productType: 3, DateTimeOffset.Now);
        Assert.Null(second.Data["cluster"]);
    }

    [Fact]
    public void Csv_is_found_by_its_reported_path_without_mount_points()
    {
        // CSV, dessen Partition nur den GUID-Pfad meldet: Abgleich mit dem Pfad aus MSCluster_ClusterSharedVolume.
        var cim = Cluster();
        cim.Answers.RemoveAll(a => a.Class is "MSCluster_ClusterSharedVolume" or "MSCluster_DiskPartition");
        cim.Answer(Ns, "MSCluster_ClusterSharedVolume", Row(("Name", "Cluster Disk 1"), ("VolumeName", @"\\?\Volume{bbbb}\")));
        cim.Answer(Ns, "MSCluster_DiskPartition",
            Row(("Path", @"\\?\Volume{bbbb}"), ("VolumeLabel", "CSV1"), ("FileSystem", "CSVFS"), ("TotalSize", 1024u), ("FreeSpace", 512u)),
            Row(("Path", @"\\?\Volume{cccc}"), ("VolumeLabel", "Daten"), ("FileSystem", "NTFS"), ("TotalSize", 1024u), ("FreeSpace", 512u)));
        var volumes = Read(cim)["volumes"]!.AsArray();
        var csv = volumes.Single(v => (string?)v!["label"] == "CSV1")!;
        Assert.True((bool?)csv["sharedVolume"]);
        Assert.Equal("ZZZQA-HV01", (string?)csv["ownerNode"]);
        // Gegenprobe: der andere GUID-Pfad ist kein CSV.
        Assert.False((bool?)volumes.Single(v => (string?)v!["label"] == "Daten")!["sharedVolume"]);
    }

    [Fact]
    public async Task Server_without_cluster_has_no_cluster_data_and_no_cluster_queries()
    {
        var cim = new FakeCim();
        var output = Output("zzzqa-srv01");
        await WindowsCollector.ReadDetailsAsync(Context(output), cim, productType: 3, DateTimeOffset.Now);
        Assert.Null(output.Data["clusterName"]);
        Assert.DoesNotContain(cim.Queries, q => q.Ns == Ns);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("Cluster", StringComparison.Ordinal));
        // Gegenprobe: mit Namespace wird gelesen.
        var clustered = Output("zzzqa-hv01");
        var withCluster = Cluster();
        await WindowsCollector.ReadDetailsAsync(Context(clustered), withCluster, productType: 3, DateTimeOffset.Now);
        Assert.Contains(withCluster.Queries, q => q.Ns == Ns);
    }

    private static CollectorOutput Node(string target, string? cluster, JsonObject? data)
    {
        var o = Output(target);
        o.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        o.Data["computerSystem"] = new JsonObject { ["DNSHostName"] = target };
        if (cluster is not null) o.Data["clusterName"] = cluster;
        if (data is not null) o.Data["cluster"] = data;
        return o;
    }

    private static List<string> ClusterTexts(params CollectorOutput[] outputs) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, DateTimeOffset.Now).Sections.SingleOrDefault(s => s.Title == "Failover-Cluster") is { } s
            ? Texts(s).ToList()
            : [];

    [Fact]
    public void Document_shows_cluster_with_problems()
    {
        var texts = ClusterTexts(Node("zzzqa-hv01", "zzzqa-clu", Read(Cluster())), Node("zzzqa-hv02", "zzzqa-clu", null));

        Assert.Contains("Cluster zzzqa-clu", texts);
        Assert.Contains("Windows Server 2022", texts);
        Assert.Contains(texts, t => t.StartsWith("File Share Witness (File Share Witness, online)", StringComparison.Ordinal));
        Assert.Contains("Nicht aktive Knoten: ZZZQA-HV02 (angehalten).", texts);
        Assert.Contains("ja (dynamisch entzogen)", texts);
        Assert.Contains("Rollen nicht online: ZZZQA-VM-APP (fehlgeschlagen).", texts);
        Assert.Contains("Virtual Machine ZZZQA-VM-APP", texts);
        Assert.Contains(texts, t => t.StartsWith(@"Weniger als 10 % frei: C:\ClusterStorage\Volume2.", StringComparison.Ordinal) && t.EndsWith("Volle CSVs halten VMs an.", StringComparison.Ordinal));
        Assert.DoesNotContain(texts, t => t.Contains(@"Volume1.", StringComparison.Ordinal));
        Assert.Contains("Cluster und Clients", texts);
        // Kernrollen stehen nicht in der Rollentabelle.
        Assert.DoesNotContain("Cluster Group", texts);
    }

    [Fact]
    public void Available_storage_is_no_role_and_a_full_plain_disk_does_not_mention_csv()
    {
        var cim = Cluster();
        cim.Answers.RemoveAll(a => a.Class is "MSCluster_ResourceGroup" or "MSCluster_DiskPartition");
        // „Available Storage“ ohne IsCore (so liefern es manche Versionen): am Typ 2 erkannt.
        cim.Answer(Ns, "MSCluster_ResourceGroup",
            Row(("Name", "Available Storage"), ("GroupType", 2u), ("OwnerNode", "ZZZQA-HV01"), ("State", 1)),
            Row(("Name", "ZZZQA-VM-DC"), ("GroupType", 111u), ("OwnerNode", "ZZZQA-HV01"), ("State", 0), ("IsCore", false)));
        cim.Answer(Ns, "MSCluster_DiskPartition", Row(("Path", "Q:"), ("VolumeLabel", "Daten"), ("TotalSize", 1000u), ("FreeSpace", 10u)));
        var texts = ClusterTexts(Node("zzzqa-hv01", "zzzqa-clu", Read(cim)));
        Assert.DoesNotContain("Available Storage", texts);
        Assert.DoesNotContain(texts, t => t.StartsWith("Rollen nicht online", StringComparison.Ordinal));
        Assert.Contains("ZZZQA-VM-DC", texts); // Gegenprobe: echte Rolle bleibt
        Assert.Contains("Weniger als 10 % frei: Q:.", texts);
    }

    [Fact]
    public void Document_has_no_cluster_chapter_without_cluster_and_says_when_none_could_be_read()
    {
        Assert.Empty(ClusterTexts(Node("zzzqa-srv01", null, null)));
        var texts = ClusterTexts(Node("zzzqa-hv01", "zzzqa-clu", null));
        Assert.Contains(texts, t => t.StartsWith("Der Cluster konnte von keinem Knoten gelesen werden", StringComparison.Ordinal));
    }

    [Fact]
    public void Healthy_cluster_has_no_problem_notes()
    {
        var cim = Cluster();
        cim.Answers.RemoveAll(a => a.Class is "MSCluster_Node" or "MSCluster_ResourceGroup" or "MSCluster_Resource" or "MSCluster_DiskPartition");
        cim.Answer(Ns, "MSCluster_Node", Row(("Name", "ZZZQA-HV01"), ("State", 0), ("NodeWeight", 1u), ("DynamicWeight", 1u)));
        cim.Answer(Ns, "MSCluster_ResourceGroup", Row(("Name", "ZZZQA-VM-DC"), ("GroupType", 111u), ("OwnerNode", "ZZZQA-HV01"), ("State", 0), ("IsCore", false)));
        cim.Answer(Ns, "MSCluster_Resource", Row(("Name", "Virtual Machine ZZZQA-VM-DC"), ("Type", "Virtual Machine"), ("State", 2)));
        cim.Answer(Ns, "MSCluster_DiskPartition", Row(("Path", @"C:\ClusterStorage\Volume1"), ("TotalSize", 1000u), ("FreeSpace", 500u)));
        var texts = ClusterTexts(Node("zzzqa-hv01", "zzzqa-clu", Read(cim)));
        Assert.Contains("Virtuelle Maschine", texts);
        Assert.DoesNotContain(texts, t => t.StartsWith("Nicht aktive Knoten", StringComparison.Ordinal) || t.StartsWith("Rollen nicht online", StringComparison.Ordinal)
                                          || t.StartsWith("Weniger als", StringComparison.Ordinal) || t == "Fehlgeschlagene Ressourcen");
    }
}
