using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Logical view from made-up raw data (zzzqa, addresses from the documentation ranges): subnets from address and mask, router
/// detection including exceptions, VLAN from the interface name, second figure in HTML, Word and draw.io.
/// </summary>
public sealed class LogicalMapTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static readonly DateTimeOffset When = new(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1));

    /// <summary>Layer 3 switch with VLAN interfaces in two subnets.</summary>
    private static CollectorOutput Router(string? cls = null, int? forwarding = 1, string target = "192.0.2.1") => new()
    {
        Collector = "snmp", Target = target, Category = CollectorCategory.Network,
        Data = new JsonObject
        {
            ["snmp"] = new JsonObject
            {
                ["class"] = cls,
                ["ipForwarding"] = forwarding,
                ["system"] = new JsonObject { ["name"] = "zzzqa-l3" },
                ["ports"] = new JsonArray(
                    new JsonObject { ["ifIndex"] = 10, ["name"] = "Vlan10" },
                    new JsonObject { ["ifIndex"] = 20, ["name"] = "Vlan20" }),
                ["addresses"] = new JsonArray(
                    new JsonObject { ["address"] = "192.0.2.1", ["mask"] = "255.255.255.0", ["ifIndex"] = 10 },
                    new JsonObject { ["address"] = "198.51.100.1", ["mask"] = "255.255.255.0", ["ifIndex"] = 20 },
                    new JsonObject { ["address"] = "127.0.0.1", ["mask"] = "255.0.0.0", ["ifIndex"] = 1 }),
            },
        },
    };

    /// <summary>Windows with IPv4 and IPv6 alternating, as Win32_NetworkAdapterConfiguration delivers them.</summary>
    private static CollectorOutput Windows(string target, string name, string mask = "255.255.255.0", string? gateway = "192.0.2.1", string model = "zzzqa") => new()
    {
        Collector = "windows", Target = target, Category = CollectorCategory.Windows,
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Model"] = model },
            ["networkAdapters"] = new JsonArray(new JsonObject
            {
                ["MACAddress"] = "02:00:5E:20:00:01",
                ["IPAddress"] = new JsonArray("fe80::1", target),
                ["IPSubnet"] = new JsonArray("64", mask),
                ["DefaultIPGateway"] = gateway is null ? new JsonArray() : new JsonArray(gateway),
            }),
        },
    };

    /// <summary>Without "cidr", Proxmox reports address and mask; the collector then writes "address/255.255.255.0".</summary>
    private static CollectorOutput Proxmox(string cidr, string target = "198.51.100.20") => new()
    {
        Collector = "proxmox", Target = target, Category = CollectorCategory.Virtualization,
        Data = new JsonObject
        {
            ["proxmox"] = new JsonObject
            {
                ["nodes"] = new JsonArray(new JsonObject
                {
                    ["name"] = "zzzqa-pve",
                    ["network"] = new JsonArray(new JsonObject { ["iface"] = "vmbr0", ["cidr"] = cidr, ["gateway"] = "198.51.100.1" }),
                }),
            },
        },
    };

    private static MapSubnet Subnet(LogicalMap.Result r, string cidr) => Assert.Single(r.Subnets, s => s.Cidr == cidr);

    // ---------- Subnets and routers ----------

    [Theory]
    [InlineData("198.51.100.20/24")]
    [InlineData("198.51.100.20/255.255.255.0")]
    public void Router_connects_its_subnets_and_systems_land_in_theirs(string proxmoxCidr)
    {
        var r = LogicalMap.Build([Router(), Windows("192.0.2.50", "zzzqa-win1"), Proxmox(proxmoxCidr)]);

        Assert.Equal(["192.0.2.0/24", "198.51.100.0/24"], r.Subnets.Select(s => s.Cidr));
        var router = Assert.Single(r.Graph.Nodes, n => n.Kind == MapNodeKind.Network);
        Assert.Equal("Router / Layer-3", router.Detail);
        Assert.Equal(2, r.Graph.Links.Count);
        Assert.All(r.Graph.Links, l => Assert.Equal(MapLinkSource.Address, l.Source));
        Assert.Contains(r.Graph.Links, l => l.PortA == "Vlan10 192.0.2.1" && l.B == "net:192.0.2.0/24");

        var lan = Subnet(r, "192.0.2.0/24");
        Assert.Equal(10, lan.Vlan);
        Assert.Equal(["zzzqa-win1"], lan.Systems);
        Assert.Equal(["192.0.2.1"], lan.ReportedGateways);
        // Both spellings of the Proxmox mask lead to the correct subnet.
        var dmz = Subnet(r, "198.51.100.0/24");
        Assert.Equal(20, dmz.Vlan);
        Assert.Equal(["zzzqa-pve"], dmz.Systems);
        Assert.Equal(["198.51.100.1"], dmz.ReportedGateways);
        // Loopback connects nothing.
        Assert.DoesNotContain(r.Subnets, s => s.Cidr.StartsWith("127.", StringComparison.Ordinal));
    }

    public static TheoryData<string, bool> RouterCases => new()
    {
        { "plain", true },          // Positive control
        { "unknown-forwarding", true },
        { "storage", false },       // Storage system with management and iSCSI network
        { "ups", false },
        { "no-forwarding", false }, // explicitly reports not to route
        { "windows-snmp", false },  // Windows server with SNMP service
    };

    [Theory]
    [MemberData(nameof(RouterCases))]
    public void Only_network_devices_that_may_route_are_routers(string variant, bool isRouter)
    {
        List<CollectorOutput> outputs = variant switch
        {
            "plain" => [Router()],
            "unknown-forwarding" => [Router(forwarding: null)],
            "storage" => [Router(cls: "storage")],
            "ups" => [Router(cls: "ups")],
            "no-forwarding" => [Router(forwarding: 2)],
            "windows-snmp" => [Router(), Windows("192.0.2.1", "zzzqa-win-snmp", gateway: null)],
            _ => throw new ArgumentOutOfRangeException(nameof(variant)),
        };
        var r = LogicalMap.Build(outputs);
        // The Windows server is described by WMI (one address here); its SNMP output does not count at all.
        Assert.Equal(variant == "windows-snmp" ? 1 : 2, r.Subnets.Count);
        Assert.Equal(isRouter, r.Graph.Nodes.Any(n => n.Kind == MapNodeKind.Network));
        Assert.Equal(isRouter ? 2 : 0, r.Graph.Links.Count);
        if (variant == "unknown-forwarding")
            Assert.Equal("Routing unbekannt", r.Graph.Nodes.Single(n => n.Kind == MapNodeKind.Network).Detail);
        if (!isRouter && variant != "windows-snmp")
            Assert.Contains("zzzqa-l3", Subnet(r, "192.0.2.0/24").Systems);
    }

    [Fact]
    public void Switch_with_one_management_address_is_no_router()
    {
        var sw = Router();
        sw.Data["snmp"]!["addresses"] = new JsonArray(new JsonObject { ["address"] = "192.0.2.2", ["mask"] = "255.255.255.0", ["ifIndex"] = 10 });
        var r = LogicalMap.Build([sw]);
        Assert.Single(r.Subnets);
        Assert.Empty(r.Graph.Links);
        Assert.DoesNotContain(r.Graph.Nodes, n => n.Kind == MapNodeKind.Network);
    }

    /// <summary>Second router with its own transfer network and a VLAN name that contradicts the first one in the LAN.</summary>
    private static CollectorOutput SecondRouter(string target = "203.0.113.1")
    {
        var r = Router(target: target);
        r.Data["snmp"]!["system"]!["name"] = "zzzqa-fw";
        r.Data["snmp"]!["ports"] = new JsonArray(
            new JsonObject { ["ifIndex"] = 10, ["name"] = "Vlan11" },
            new JsonObject { ["ifIndex"] = 30, ["name"] = "ge-0/0/1" });
        r.Data["snmp"]!["addresses"] = new JsonArray(
            new JsonObject { ["address"] = "192.0.2.254", ["mask"] = "255.255.255.0", ["ifIndex"] = 10 },
            new JsonObject { ["address"] = "203.0.113.1", ["mask"] = "255.255.255.252", ["ifIndex"] = 30 });
        return r;
    }

    private static string Dump(LogicalMap.Result r) =>
        string.Join("|", r.Graph.Nodes.Select(n => n.Id + n.Label + n.Detail)) + "#"
        + string.Join("|", r.Graph.Links.Select(l => l.A + l.PortA + l.B)) + "#"
        + string.Join("|", r.Subnets.Select(s => s.Cidr + s.Vlan + string.Join(",", s.VlanConflict) + string.Join(",", s.Gateways)
                                             + string.Join(",", s.ReportedGateways) + string.Join(",", s.Systems)));

    [Fact]
    public void Same_data_in_another_order_gives_the_same_result()
    {
        // Several outputs per collector (one router under two addresses, a second router, three Windows), so that the order
        // matters.
        List<CollectorOutput> outputs =
        [
            Router(), SecondRouter(), Router(target: "198.51.100.1"), Windows("192.0.2.50", "zzzqa-win1"), Windows("192.0.2.51", "zzzqa-dup"),
            Windows("192.0.2.52", "zzzqa-dup"), Proxmox("198.51.100.20/24"),
        ];
        var forward = Dump(LogicalMap.Build(outputs));
        Assert.Equal(forward, Dump(LogicalMap.Build(outputs.AsEnumerable().Reverse().ToList())));
        Assert.Equal(forward, Dump(LogicalMap.Build([.. outputs.Where((_, i) => i % 2 == 1), .. outputs.Where((_, i) => i % 2 == 0)])));
        // Counter-check: different data yields something different.
        Assert.NotEqual(forward, Dump(LogicalMap.Build(outputs.Skip(1).ToList())));
    }

    [Fact]
    public void Router_read_under_two_addresses_is_one_router()
    {
        var r = LogicalMap.Build([Router(), Router(target: "198.51.100.1")]);
        var router = Assert.Single(r.Graph.Nodes, n => n.Kind == MapNodeKind.Network);
        Assert.Equal("snmp:192.0.2.1", router.Id);
        Assert.Equal(2, r.Graph.Links.Count);
        Assert.Single(Subnet(r, "192.0.2.0/24").Gateways);
        // Counter-check: two routers with the same factory name but different addresses remain two.
        var other = Router(target: "203.0.113.9");
        other.Data["snmp"]!["addresses"] = new JsonArray(
            new JsonObject { ["address"] = "203.0.113.9", ["mask"] = "255.255.255.252", ["ifIndex"] = 10 },
            new JsonObject { ["address"] = "198.51.100.2", ["mask"] = "255.255.255.0", ["ifIndex"] = 20 });
        var two = LogicalMap.Build([Router(), other]);
        Assert.Equal(2, two.Graph.Nodes.Count(n => n.Kind == MapNodeKind.Network));
        Assert.Equal(["zzzqa-l3", "zzzqa-l3"], Subnet(two, "198.51.100.0/24").Gateways.Select(g => g.Router));
    }

    [Fact]
    public void Two_routers_in_one_subnet_both_connect_and_conflicting_vlans_are_not_guessed()
    {
        var r = LogicalMap.Build([Router(), SecondRouter(), Proxmox("192.0.2.30/24")]);
        var lan = Subnet(r, "192.0.2.0/24");
        Assert.Equal(["zzzqa-fw", "zzzqa-l3"], lan.Gateways.Select(g => g.Router).Order());
        Assert.Null(lan.Vlan);
        Assert.Equal([10, 11], lan.VlanConflict);
        Assert.Equal(2, r.Graph.Links.Count(l => l.B == "net:192.0.2.0/24"));
        // Positive control: only one name in the DMZ network, so one VLAN.
        Assert.Equal(20, Subnet(r, "198.51.100.0/24").Vlan);
        Assert.Empty(Subnet(r, "198.51.100.0/24").VlanConflict);
    }

    [Fact]
    public void Router_interface_names_win_over_other_systems()
    {
        var pve = Proxmox("192.0.2.30/24");
        pve.Data["proxmox"]!["nodes"]![0]!["network"]![0]!["iface"] = "vlan99";
        Assert.Equal(10, Subnet(LogicalMap.Build([Router(), pve]), "192.0.2.0/24").Vlan);
        // Counter-check: without a router the name on the Proxmox node counts.
        Assert.Equal(99, Subnet(LogicalMap.Build([pve]), "192.0.2.0/24").Vlan);
    }

    [Fact]
    public void Hypervisor_with_snmp_service_is_no_router_but_shared_docker_networks_do_not_hide_one()
    {
        // Proxmox node whose SNMP service was read under the same address.
        var pveSnmp = Router(target: "198.51.100.20");
        Assert.DoesNotContain(LogicalMap.Build([pveSnmp, Proxmox("198.51.100.20/24")]).Graph.Nodes, n => n.Kind == MapNodeKind.Network);
        // Shared Docker network (172.17.0.1 on router and Windows), nothing else in common: the router stays.
        var router = Router();
        router.Data["snmp"]!["addresses"]!.AsArray().Add(new JsonObject { ["address"] = "172.17.0.1", ["mask"] = "255.255.0.0", ["ifIndex"] = 99 });
        var win = Windows("192.0.2.50", "zzzqa-win1");
        win.Data["networkAdapters"]!.AsArray().Add(new JsonObject
        {
            ["IPAddress"] = new JsonArray("172.17.0.1"), ["IPSubnet"] = new JsonArray("255.255.0.0"),
        });
        Assert.Single(LogicalMap.Build([router, win]).Graph.Nodes, n => n.Kind == MapNodeKind.Network);
    }

    [Fact]
    public void Local_windows_run_does_not_hide_routers_with_a_loopback_address()
    {
        // Read locally against 127.0.0.1; the router has 127.0.0.1 in its address table.
        var r = LogicalMap.Build([Router(), Windows("127.0.0.1", "zzzqa-local")]);
        Assert.Single(r.Graph.Nodes, n => n.Kind == MapNodeKind.Network);
    }

    [Fact]
    public void Different_systems_with_the_same_name_are_listed_with_their_address()
    {
        var a = Proxmox("198.51.100.20/24");
        var b = Proxmox("198.51.100.21/24", target: "198.51.100.21");
        a.Data["proxmox"]!["nodes"]![0]!["name"] = "pve";
        b.Data["proxmox"]!["nodes"]![0]!["name"] = "pve";
        var r = LogicalMap.Build([a, b, Windows("198.51.100.50", "zzzqa-win1")]);
        Assert.Equal(["pve (198.51.100.20)", "pve (198.51.100.21)", "zzzqa-win1"], Subnet(r, "198.51.100.0/24").Systems);
        Assert.Contains("3 Systeme", r.Graph.Nodes.Single(n => n.Id == "net:198.51.100.0/24").Detail, StringComparison.Ordinal);
        // Counter-check: a system with two addresses in the same network appears once and without an address.
        var multi = Windows("198.51.100.60", "zzzqa-multi");
        multi.Data["networkAdapters"]![0]!["IPAddress"] = new JsonArray("198.51.100.60", "198.51.100.61");
        multi.Data["networkAdapters"]![0]!["IPSubnet"] = new JsonArray("255.255.255.0", "255.255.255.0");
        var single = LogicalMap.Build([multi]);
        Assert.Equal(["zzzqa-multi"], Subnet(single, "198.51.100.0/24").Systems);
        Assert.Equal("1 System", single.Graph.Nodes.Single().Detail);
    }

    [Fact]
    public void Overlapping_subnets_and_unread_gateways_are_named()
    {
        var wrongMask = Windows("192.0.2.60", "zzzqa-mask", mask: "255.255.254.0", gateway: "192.0.2.253");
        var r = LogicalMap.Build([Router(), wrongMask]);
        Assert.Equal([("192.0.2.0/23", "192.0.2.0/24")], r.Overlaps);
        Assert.Equal(["192.0.2.253 (kein gelesener Router)"], Subnet(r, "192.0.2.0/23").ReportedGateways);
        // Counter-check: adjacent networks do not overlap, and the router's gateway has been read.
        var ok = LogicalMap.Build([Router(), Windows("192.0.2.50", "zzzqa-win1")]);
        Assert.Empty(ok.Overlaps);
        Assert.Equal(["192.0.2.1"], Subnet(ok, "192.0.2.0/24").ReportedGateways);
        var doc = DocumentBuilder.Build("ZZZ QA", [Router(), wrongMask], When);
        Assert.Contains(doc.Sections.Single(s => s.Title == "Netzwerkkarte").Subsections.Single().Blocks.OfType<ParagraphBlock>(),
            p => p.Text.Contains("192.0.2.0/23 enthält 192.0.2.0/24", StringComparison.Ordinal));
    }

    [Fact]
    public void Esxi_vmkernel_and_bmc_addresses_are_used()
    {
        var esx = new CollectorOutput
        {
            Collector = "vcenter", Target = "203.0.113.200", Category = CollectorCategory.Virtualization,
            Data = new JsonObject
            {
                ["vsphere"] = new JsonObject
                {
                    ["hosts"] = new JsonArray(new JsonObject
                    {
                        ["name"] = "zzzqa-esx1",
                        ["vmkernel"] = new JsonArray(
                            new JsonObject { ["device"] = "vmk0", ["ip"] = "192.0.2.40", ["mask"] = "255.255.255.0" },
                            new JsonObject { ["device"] = "vmk1", ["ip"] = "198.51.100.40", ["mask"] = "255.255.255.0" }),
                    }),
                },
            },
        };
        var bmc = new CollectorOutput
        {
            Collector = "redfish", Target = "192.0.2.41", Category = CollectorCategory.Hardware,
            Data = new JsonObject
            {
                ["redfish"] = new JsonObject
                {
                    ["managers"] = new JsonArray(new JsonObject
                    {
                        ["ethernet"] = new JsonArray(new JsonObject
                        {
                            ["ipv4"] = new JsonArray(new JsonObject { ["address"] = "192.0.2.41", ["subnetMask"] = "255.255.255.0", ["gateway"] = "192.0.2.1" }),
                        }),
                    }),
                },
            },
        };
        var r = LogicalMap.Build([esx, bmc]);
        Assert.Equal(["BMC 192.0.2.41", "zzzqa-esx1"], Subnet(r, "192.0.2.0/24").Systems);
        Assert.Equal(["zzzqa-esx1"], Subnet(r, "198.51.100.0/24").Systems);
        Assert.Equal(["192.0.2.1 (kein gelesener Router)"], Subnet(r, "192.0.2.0/24").ReportedGateways);
        // An ESXi host with two networks is not a router.
        Assert.Empty(r.Graph.Links);
    }

    [Theory]
    [InlineData("255.255.255.0", 24)]
    [InlineData("24", 24)]
    [InlineData("255.255.255.252", 30)]
    [InlineData("255.255.255.255", 32)]
    [InlineData("0.0.0.0", 0)]
    [InlineData("255.0.255.0", null)]
    [InlineData("33", null)]
    [InlineData("fe80::", null)]
    [InlineData("abc", null)]
    [InlineData(null, null)]
    public void Masks_are_read_in_both_notations(string? mask, int? prefix) => Assert.Equal(prefix, LogicalMap.PrefixFromMask(mask));

    [Theory]
    [InlineData("Vlan10", 10)]
    [InlineData("vlan.20", 20)]
    [InlineData("VLAN 30", 30)]
    [InlineData("Vlan-interface40", 40)]
    [InlineData("vlan4094", 4094)]
    [InlineData("vlan4095", null)]
    [InlineData("Gi1/0/1", null)]
    [InlineData("vlan10-backup", null)]
    public void Vlan_is_derived_from_interface_names_only(string name, int? vlan) => Assert.Equal(vlan, LogicalMap.VlanFromName(name));

    [Theory]
    [InlineData("192.0.2.1", true)]
    [InlineData("10.1", false)] // short form that IPAddress.TryParse would accept
    [InlineData("0x0A.0.0.1", false)]
    [InlineData("192.0.2.256", false)]
    [InlineData("169.254.10.1", false)] // APIPA
    [InlineData("0.0.0.0", false)]
    [InlineData("fe80::1", false)]
    [InlineData("zzzqa", false)]
    public void Only_usable_ipv4_addresses_count(string text, bool usable) => Assert.Equal(usable, LogicalMap.Parse(text) is not null);

    // ---------- Texts and colors ----------

    [Fact]
    public void Every_kind_and_source_has_its_own_text_and_color()
    {
        foreach (var kind in Enum.GetValues<MapNodeKind>())
        {
            Assert.False(string.IsNullOrEmpty(MapLayout.KindText(kind)));
            MapSvg.Colors(kind);
        }
        Assert.Equal(Enum.GetValues<MapNodeKind>().Length, Enum.GetValues<MapNodeKind>().Select(MapLayout.KindText).Distinct().Count());
        Assert.Equal(Enum.GetValues<MapNodeKind>().Length, Enum.GetValues<MapNodeKind>().Select(MapSvg.Colors).Distinct().Count());
        var sources = Enum.GetValues<MapLinkSource>().Select(s => MapLayout.SourceText(new MapLink("a", null, "b", null, s))).ToList();
        Assert.Equal(sources.Count, sources.Distinct().Count());
        // Counter-check: an unknown value does not silently fall back to another text.
        Assert.Throws<ArgumentOutOfRangeException>(() => MapLayout.KindText((MapNodeKind)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => MapSvg.Colors((MapNodeKind)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => MapLayout.SourceText(new MapLink("a", null, "b", null, (MapLinkSource)99)));
    }

    // ---------- Document ----------

    [Fact]
    public void Logical_view_appears_without_a_physical_map()
    {
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [Router(), Windows("192.0.2.50", "zzzqa-win1")], When);
        var map = doc.Sections.Single(s => s.Title == "Netzwerkkarte");
        var logical = Assert.Single(map.Subsections);
        Assert.Equal("Logische Ansicht", logical.Title);
        Assert.Equal("Netzwerkkarte (logisch)", Assert.Single(doc.Figures()).Title);
        // The note about draw.io and Word is in the chapter even without a physical map.
        Assert.Contains(map.Blocks.OfType<ParagraphBlock>(), p => p.Text.Contains("draw.io-Datei", StringComparison.Ordinal));
        var table = logical.Blocks.OfType<TableBlock>().Single();
        Assert.Contains(table.Rows, r => r[0] == "192.0.2.0/24" && r[1] == "10" && r[2] == "zzzqa-l3 (Vlan10, 192.0.2.1)" && r[3] == "192.0.2.1" && r[4] == "zzzqa-win1");
    }

    [Fact]
    public void Two_subnets_without_router_give_a_table_only_and_one_subnet_nothing()
    {
        var two = DocumentBuilder.Build("ZZZ QA", [Windows("192.0.2.50", "zzzqa-a"), Windows("198.51.100.50", "zzzqa-b", gateway: null)], When);
        var logical = two.Sections.Single(s => s.Title == "Netzwerkkarte").Subsections.Single(s => s.Title == "Logische Ansicht");
        Assert.Equal(2, logical.Blocks.OfType<TableBlock>().Single().Rows.Count);
        Assert.Empty(two.Figures());
        var one = DocumentBuilder.Build("ZZZ QA", [Windows("192.0.2.50", "zzzqa-a"), Windows("192.0.2.51", "zzzqa-b")], When);
        Assert.DoesNotContain(one.Sections, s => s.Title == "Netzwerkkarte");
        // A server with a second network card (iSCSI) alone does not produce a view either.
        var iscsi = Windows("192.0.2.50", "zzzqa-a");
        iscsi.Data["networkAdapters"]!.AsArray().Add(new JsonObject { ["IPAddress"] = new JsonArray("198.51.100.50"), ["IPSubnet"] = new JsonArray("255.255.255.0") });
        Assert.Equal(2, LogicalMap.Build([iscsi]).Subnets.Count);
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA", [iscsi], When).Sections, s => s.Title == "Netzwerkkarte");
    }

    [Fact]
    public void Many_systems_in_a_subnet_are_cut_in_the_table()
    {
        var outputs = Enumerable.Range(1, 12).Select(i => Windows($"192.0.2.{100 + i}", $"zzzqa-srv{i:00}")).Append(Router()).ToList();
        var doc = DocumentBuilder.Build("ZZZ QA", outputs, When);
        var row = doc.Sections.Single(s => s.Title == "Netzwerkkarte").Subsections.Single().Blocks.OfType<TableBlock>().Single()
            .Rows.Single(r => r[0] == "192.0.2.0/24");
        Assert.EndsWith(" und 2 weitere", row[4], StringComparison.Ordinal);
        Assert.Equal(DocumentBuilder.MaxSubnetSystemsShown, row[4].Split(" und ")[0].Split(", ").Length);
    }

    /// <summary>Physical and logical map together: two figures with their own parts and identifiers.</summary>
    private static DocumentModel Both() =>
        DocumentBuilder.Build("ZZZ QA Kunde", [.. NetworkMapTests.Scenario(), Router(target: "192.0.2.254")], When);

    [Fact]
    public void Word_holds_both_maps_with_distinct_ids()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "maps.docx");
        var doc = Both();
        Assert.Equal(["Netzwerkkarte (physisch)", "Netzwerkkarte (logisch)"], doc.Figures().Select(f => f.Title));
        WordRenderer.Render(doc, path);
        using var word = WordprocessingDocument.Open(path, isEditable: false);
        var errors = new OpenXmlValidator().Validate(word, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        var main = word.MainDocumentPart!;
        Assert.Equal(2, main.ImageParts.Count(p => p.ContentType == "image/svg+xml"));
        var docPr = main.Document!.Descendants<DocumentFormat.OpenXml.Drawing.Wordprocessing.DocProperties>().Select(d => d.Id!.Value).ToList();
        Assert.Equal(2, docPr.Count);
        Assert.Equal(docPr.Count, docPr.Distinct().Count());
        var embeds = main.Document.Descendants<DocumentFormat.OpenXml.Drawing.Blip>().Select(b => b.Embed!.Value).ToList();
        Assert.Equal(2, embeds.Distinct().Count());
    }

    [Fact]
    public void Drawio_has_one_page_per_map()
    {
        var x = XDocument.Parse(DrawIoWriter.Write(Both().Figures()));
        var pages = x.Descendants("diagram").ToList();
        Assert.Equal(["Netzwerkkarte (physisch)", "Netzwerkkarte (logisch)"], pages.Select(p => p.Attribute("name")!.Value));
        Assert.Equal(2, pages.Select(p => p.Attribute("id")!.Value).Distinct().Count());
        // Edges refer only to boxes of their own page.
        foreach (var page in pages)
        {
            var ids = page.Descendants().Select(e => e.Attribute("id")?.Value).OfType<string>().ToHashSet();
            var edges = page.Descendants("mxCell").Where(e => e.Attribute("edge")?.Value == "1").ToList();
            Assert.NotEmpty(edges);
            Assert.All(edges, e => Assert.Contains(e.Attribute("target")!.Value, ids));
        }
    }

    [Fact]
    public void Html_shows_filters_only_where_they_apply()
    {
        var html = HtmlRenderer.Render(Both());
        var maps = Regex.Matches(html, "<div class=\"map\">.*?</svg>", RegexOptions.Singleline).Select(m => m.Value).ToList();
        Assert.Equal(2, maps.Count);
        // Positive control: the physical map has both filters, the logical one none.
        Assert.Contains("data-hide=\"derived\"", maps[0], StringComparison.Ordinal);
        Assert.Contains("data-hide=\"unread\"", maps[0], StringComparison.Ordinal);
        Assert.DoesNotContain("data-hide", maps[1], StringComparison.Ordinal);
        Assert.Contains("net:192.0.2.0/24", maps[1], StringComparison.Ordinal);
    }
}
