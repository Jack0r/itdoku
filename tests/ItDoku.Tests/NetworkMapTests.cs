using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Netzwerkkarte aus erfundenen Rohdaten (zzzqa): Zuordnung der Geräte über MAC und Seriennummer, Verbindungen aus LLDP
/// (beidseitig) und MAC-Tabellen mit Uplink-Schwelle, STP, Sammelkasten, Darstellung in HTML, Word und draw.io.
/// Nicht prüfbar hier: wie Word das SVG zeichnet und ins PDF übernimmt, wie draw.io die Datei öffnet, das Skript im Browser.
/// </summary>
public sealed partial class NetworkMapTests : IDisposable
{
    private const string Hostile = "<script>alert(1)</script>";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    // MAC-Adressen (lokal verwaltet, 02:…)
    private const string CoreMac = "02:00:5E:10:00:01";
    private const string Sw2Mac = "02:00:5E:10:00:02";
    private const string Win1Mac = "02:00:5E:20:00:01";
    private const string Bmc1Mac = "02:00:5E:20:00:B1";
    private const string Win2Mac = "02:00:5E:20:00:02";
    private const string Win3Mac = "02:00:5E:20:00:03";
    private const string EsxMac = "02:00:5E:30:00:01";

    private static JsonObject Port(int ifIndex, string name, string? stp = null, string? alias = null) => new()
    {
        ["ifIndex"] = ifIndex, ["name"] = name, ["description"] = $"zzzqa {name}", ["alias"] = alias, ["type"] = 6, ["stp"] = stp,
    };

    private static JsonObject Lldp(int ifIndex, string localPort, string? chassis, string? name, string port, string protocol = "LLDP", string? address = null) => new()
    {
        ["protocol"] = protocol, ["ifIndex"] = ifIndex, ["localPort"] = localPort, ["chassisId"] = chassis, ["name"] = name, ["port"] = port,
        ["address"] = address,
    };

    private static JsonObject Fdb(string mac, int ifIndex) => new() { ["mac"] = mac, ["fdbId"] = 1, ["ifIndex"] = ifIndex };

    private static CollectorOutput Snmp(string target, JsonObject snmp) =>
        new() { Collector = "snmp", Target = target, Category = CollectorCategory.Network, Data = new JsonObject { ["snmp"] = snmp } };

    private static string Mac(int n) => $"02:00:5E:EE:{n / 256:X2}:{n % 256:X2}";

    /// <summary>
    /// Core (STP-Root) – sw2 über LLDP, beidseitig. sw2 hat zusätzlich einen von STP blockierten zweiten Link zum Core
    /// (nur von sw2 gemeldet), 8 IP-Telefone per CDP und einen Nachbarn mit Markup im Namen. Win1 (mit BMC über die
    /// Seriennummer zusammengeführt) an sw2 Gi0/5 und Gi0/7; ESX an Core Gi1/0/2 mit drei VMs; Win2 an Core Gi1/0/3
    /// hinter einem nicht verwalteten Switch (6 weitere MACs); Win3 an zwei Access-Ports (nicht eindeutig).
    /// </summary>
    internal static List<CollectorOutput> Scenario(int coreUplinkMacs = 5)
    {
        var core = Snmp("192.0.2.1", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-core1", ["bridgeMac"] = CoreMac, ["vendor"] = "Cisco" },
            ["entities"] = new JsonArray(new JsonObject { ["class"] = "chassis", ["model"] = "zzzqa-C9500" }),
            ["ports"] = new JsonArray(Port(1, "Gi1/0/1"), Port(2, "Gi1/0/2"), Port(3, "Gi1/0/3"), Port(4, "Gi1/0/4"), Port(5, "Gi1/0/5"), Port(9, "Gi1/0/9")),
            ["neighbors"] = new JsonArray(Lldp(1, "Gi1/0/1", Sw2Mac, "zzzqa-sw2", "zzzqa Gi0/24")), // Gegenseite nennt die Beschreibung
            ["macTable"] = new JsonArray(
                Fdb(Win1Mac, 1), Fdb(Sw2Mac, 1), // hinter dem LLDP-Uplink: nur hindurch gesehen
                Fdb(EsxMac, 2), Fdb(Mac(901), 2), Fdb(Mac(902), 2), Fdb(Mac(903), 2), // ESX mit drei VMs
                Fdb(Win2Mac, 3), Fdb(Mac(1), 3), Fdb(Mac(2), 3), Fdb(Mac(3), 3), Fdb(Mac(4), 3), Fdb(Mac(5), 3), Fdb(Mac(6), 3),
                Fdb(Mac(10), 4), Fdb(Mac(11), 4), // zwei Endgeräte
                Fdb(Win3Mac, 5)),
            ["stp"] = new JsonObject { ["rootBridge"] = CoreMac, ["isRoot"] = true },
            ["uplinkMacs"] = coreUplinkMacs,
        });
        var phones = Enumerable.Range(10, 8).Select(i => (JsonNode)Lldp(i, $"Gi0/{i}", null, $"zzzqa-phone{i}", "Port 1", "CDP")).ToList();
        var sw2 = Snmp("192.0.2.2", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-sw2", ["bridgeMac"] = Sw2Mac },
            ["ports"] = new JsonArray([Port(24, "Gi0/24", alias: "zzzqa Uplink"), Port(5, "Gi0/5"), Port(6, "Gi0/6", stp: "blocking"),
                Port(7, "Gi0/7"), Port(8, "Gi0/8"), .. Enumerable.Range(10, 11).Select(i => (JsonNode)Port(i, $"Gi0/{i}"))]),
            ["neighbors"] = new JsonArray([
                Lldp(24, "Gi0/24", CoreMac, "zzzqa-core1", "Gi1/0/1"),
                Lldp(6, "Gi0/6", CoreMac, "zzzqa-core1", "Gi1/0/9"),
                .. phones,
                Lldp(20, "Gi0/20", null, Hostile, "eth0"),
            ]),
            ["macTable"] = new JsonArray(Fdb(Win1Mac, 5), Fdb(Bmc1Mac, 7), Fdb(Win1Mac, 24), Fdb(Win3Mac, 8)),
            ["stp"] = new JsonObject { ["rootBridge"] = CoreMac, ["isRoot"] = false },
        });
        var win1 = Windows("192.0.2.11", "zzzqa-win1", Win1Mac, "ZZZQA-SN-1");
        var bmc1 = new CollectorOutput
        {
            Collector = "redfish", Target = "192.0.2.111", Category = CollectorCategory.Hardware,
            Data = new JsonObject
            {
                ["redfish"] = new JsonObject
                {
                    ["systems"] = new JsonArray(new JsonObject { ["manufacturer"] = "zzzqa", ["model"] = "R1", ["serialNumber"] = "ZZZQA-SN-1", ["ethernet"] = new JsonArray() }),
                    ["managers"] = new JsonArray(new JsonObject
                    {
                        ["ethernet"] = new JsonArray(new JsonObject { ["mac"] = Bmc1Mac.ToLowerInvariant().Replace(':', '-'), ["ipv4"] = new JsonArray(new JsonObject { ["address"] = "192.0.2.111" }) }),
                    }),
                },
            },
        };
        var esx = new CollectorOutput
        {
            Collector = "vcenter", Target = "192.0.2.50", Category = CollectorCategory.Virtualization,
            Data = new JsonObject
            {
                ["vsphere"] = new JsonObject
                {
                    ["hosts"] = new JsonArray(new JsonObject
                    {
                        ["name"] = "zzzqa-esx1", ["product"] = "VMware ESXi 8.0", ["pnics"] = new JsonArray(new JsonObject { ["mac"] = EsxMac.ToLowerInvariant() }),
                    }),
                    ["vms"] = new JsonArray(new JsonObject
                    {
                        ["nics"] = new JsonArray(new JsonObject { ["mac"] = Mac(901) }, new JsonObject { ["mac"] = Mac(902) }, new JsonObject { ["mac"] = Mac(903) }),
                    }),
                },
            },
        };
        var vm = Windows("192.0.2.60", "zzzqa-vm1", Mac(901), null, model: "VMware Virtual Platform");
        return [core, sw2, win1, bmc1, Windows("192.0.2.12", "zzzqa-win2", Win2Mac, null), Windows("192.0.2.13", "zzzqa-win3", Win3Mac, null), esx, vm];
    }

    private static CollectorOutput Windows(string target, string name, string mac, string? serial, string model = "zzzqa Server") => new()
    {
        Collector = "windows", Target = target, Category = CollectorCategory.Windows,
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Model"] = model, ["Manufacturer"] = "zzzqa" },
            ["bios"] = new JsonObject { ["SerialNumber"] = serial },
            ["networkAdapters"] = new JsonArray(new JsonObject { ["MACAddress"] = mac, ["IPAddress"] = new JsonArray(target) }),
        },
    };

    private static MapLink Link(NetworkGraph g, string a, string b) =>
        Assert.Single(g.Links, l => (Label(g, l.A), Label(g, l.B)) == (a, b) || (Label(g, l.A), Label(g, l.B)) == (b, a));

    private static string Label(NetworkGraph g, string id) => g.Node(id).Label;

    // ---------- Graph ----------

    [Fact]
    public void Devices_are_merged_by_mac_and_serial_and_vms_stay_off_the_map()
    {
        var g = NetworkMap.Build(Scenario());
        var labels = g.Nodes.Where(n => n.Kind != MapNodeKind.Unread).Select(n => n.Label).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["zzzqa-core1", "zzzqa-esx1", "zzzqa-sw2", "zzzqa-win1", "zzzqa-win2", "zzzqa-win3"], labels);
        var win1 = g.Nodes.Single(n => n.Label == "zzzqa-win1");
        // BMC und Windows über die Seriennummer ein Gerät; Name und Abschnitt von Windows.
        Assert.Equal((MapNodeKind.Server, "windows:192.0.2.11"), (win1.Kind, win1.Key));
        Assert.Equal(MapNodeKind.Hypervisor, g.Nodes.Single(n => n.Label == "zzzqa-esx1").Kind);
        Assert.True(g.Nodes.Single(n => n.Label == "zzzqa-core1").StpRoot);
        Assert.False(g.Nodes.Single(n => n.Label == "zzzqa-sw2").StpRoot);
        // Endgeräte: nur die zwei an Gi1/0/4 (der Port mit sechs fremden MACs gilt als Uplink, VMs zählen nicht).
        Assert.Equal(2, g.Nodes.Single(n => n.Label == "zzzqa-core1").Endpoints);
    }

    [Fact]
    public void Lldp_from_both_sides_is_one_link_and_a_blocked_port_is_marked()
    {
        var g = NetworkMap.Build(Scenario());
        var links = g.Links.Where(l => (Label(g, l.A), Label(g, l.B)) is ("zzzqa-core1", "zzzqa-sw2") or ("zzzqa-sw2", "zzzqa-core1")).ToList();
        Assert.Equal(2, links.Count);
        var main = Assert.Single(links, l => l.BothSides);
        // Portnamen über ifAlias/ifDescr der Gegenseite erkannt; beide Ports bleiben.
        Assert.Equal(MapLinkSource.Lldp, main.Source);
        Assert.Equal(["Gi0/24", "Gi1/0/1"], new[] { main.PortA, main.PortB }.Order(StringComparer.Ordinal));
        var blocked = Assert.Single(links, l => !l.BothSides);
        Assert.True(blocked.Blocked);
        Assert.False(main.Blocked);
    }

    [Fact]
    public void Mac_tables_attach_known_systems_to_access_ports_only()
    {
        var g = NetworkMap.Build(Scenario());
        // ESX: drei VM-MACs am Port zählen nicht als fremde Geräte.
        var esx = Link(g, "zzzqa-core1", "zzzqa-esx1");
        Assert.Equal((MapLinkSource.MacTable, "Gi1/0/2", (string?)null), (esx.Source, esx.PortA, esx.Note));
        // Win1 nicht am LLDP-Uplink des Core, sondern zweimal an sw2 (Netzwerkkarte und BMC).
        var win1 = g.Links.Where(l => Label(g, l.B) == "zzzqa-win1").ToList();
        Assert.Equal([("zzzqa-sw2", "Gi0/5"), ("zzzqa-sw2", "Gi0/7")], win1.Select(l => (Label(g, l.A), l.PortA!)));
        // Win2: einziger Port, aber mit sechs weiteren MACs → Hinweis auf einen nicht verwalteten Switch.
        var win2 = Link(g, "zzzqa-core1", "zzzqa-win2");
        Assert.Contains("6 weiteren MAC-Adressen", win2.Note, StringComparison.Ordinal);
        // Win3 an zwei Access-Ports: keine Linie, sondern ein Hinweis.
        Assert.DoesNotContain(g.Links, l => Label(g, l.B) == "zzzqa-win3");
        Assert.Contains(g.Ambiguous, a => a.Device == "zzzqa-win3" && a.Text.Contains("Gi1/0/5", StringComparison.Ordinal) && a.Text.Contains("Gi0/8", StringComparison.Ordinal));
    }

    [Fact]
    public void Uplink_threshold_from_the_project_decides_about_the_note()
    {
        // Gegenprobe zur Schwelle: Bei 10 gilt der Port mit sechs fremden MACs als Access-Port, ohne Hinweis.
        var g = NetworkMap.Build(Scenario(coreUplinkMacs: 10));
        Assert.Null(Link(g, "zzzqa-core1", "zzzqa-win2").Note);
        // … und dann zählen seine MACs als Endgeräte.
        Assert.Equal(8, g.Nodes.Single(n => n.Label == "zzzqa-core1").Endpoints);
    }

    [Fact]
    public void Same_name_without_mac_or_address_is_not_merged()
    {
        // Werksname „switch“ zweimal: zwei Geräte, kein Link zwischen ihnen über den Namen.
        var a = Snmp("192.0.2.70", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "switch", ["bridgeMac"] = "02:00:5E:70:00:01" },
            ["ports"] = new JsonArray(Port(1, "1")),
            ["neighbors"] = new JsonArray(Lldp(1, "1", "zzzqa-local-id", "switch", "2")),
        });
        var b = Snmp("192.0.2.71", new JsonObject { ["system"] = new JsonObject { ["name"] = "switch", ["bridgeMac"] = "02:00:5E:70:00:02" } });
        var g = NetworkMap.Build([a, b]);
        Assert.Equal(2, g.Nodes.Count(n => n.Kind == MapNodeKind.Network));
        var link = Assert.Single(g.Links);
        Assert.Equal(MapNodeKind.Unread, g.Node(link.B).Kind);

        // Positivkontrolle: mit der Verwaltungsadresse des zweiten wird es dieser.
        a.Data["snmp"]!["neighbors"]![0]!["address"] = "192.0.2.71";
        var g2 = NetworkMap.Build([a, b]);
        Assert.Equal("snmp:192.0.2.71", Assert.Single(g2.Links).B);
    }

    [Theory]
    [InlineData("aa-bb-cc-dd-ee-0f", "AA:BB:CC:DD:EE:0F")]
    [InlineData("aabb.ccdd.ee0f", "AA:BB:CC:DD:EE:0F")]
    [InlineData("AA:BB:CC:DD:EE:0F", "AA:BB:CC:DD:EE:0F")]
    [InlineData("01:00:5E:00:00:01", null)] // Multicast
    [InlineData("00:00:00:00:00:00", null)]
    [InlineData("zzzqa-ap-chassis", null)]
    [InlineData("AA:BB:CC:DD:EE", null)]
    public void Mac_addresses_are_normalised(string text, string? expected) => Assert.Equal(expected, NetworkMap.Mac(text));

    [Fact]
    public void Ports_sort_naturally() =>
        Assert.Equal(["Gi1/0/2", "Gi1/0/10", "Te1/1/1"], new[] { "Te1/1/1", "Gi1/0/10", "Gi1/0/2" }.Order(NetworkMap.PortComparer.Instance));

    // ---------- Layout ----------

    [Fact]
    public void Layout_is_deterministic_and_groups_unread_leaves()
    {
        var outputs = Scenario();
        var first = MapSvg.Render(MapLayout.Build(NetworkMap.Build(outputs), "Karte"));
        // Reihenfolge innerhalb der Rohdaten umkehren (Ports, Nachbarn, MAC-Tabelle) und die der Ausgaben.
        foreach (var o in outputs.Where(o => o.Collector == "snmp"))
            foreach (var key in new[] { "ports", "neighbors", "macTable" })
                if (o.Data["snmp"]![key] is JsonArray rows)
                    o.Data["snmp"]![key] = new JsonArray(Enumerable.Reverse(rows).Select(n => n!.DeepClone()).ToArray());
        outputs.Reverse();
        // Gegenprobe: die Umkehr hat die Rohdaten wirklich verändert.
        Assert.NotEqual(Scenario()[1].Data["snmp"]!["neighbors"]!.ToJsonString(),
            outputs.Single(o => o.Target == "192.0.2.2").Data["snmp"]!["neighbors"]!.ToJsonString());
        Assert.Equal(first, MapSvg.Render(MapLayout.Build(NetworkMap.Build(outputs), "Karte")));

        var d = MapLayout.Build(NetworkMap.Build(Scenario()), "Karte");
        // Acht Telefone und der Nachbar mit Markup hängen nur an sw2: ein Sammelkasten.
        var group = Assert.Single(d.Boxes, b => b.Grouped > 0);
        Assert.Equal((9, "9 weitere Nachbarn"), (group.Grouped, group.Label));
        Assert.Contains("zzzqa-phone10", group.Tooltip, StringComparison.Ordinal);
        // Die Root-Bridge steht oben, nichts überlappt.
        var core = d.Boxes.Single(b => b.Label == "zzzqa-core1");
        Assert.Equal(d.Boxes.Min(b => b.Y), core.Y);
        foreach (var a in d.Boxes)
            foreach (var b in d.Boxes.Where(b => string.CompareOrdinal(b.Id, a.Id) > 0))
                Assert.False(a.X < b.X + b.W && b.X < a.X + a.W && a.Y < b.Y + b.H && b.Y < a.Y + a.H, $"{a.Label} überlappt {b.Label}");
        // Win3 ohne Verbindung im eigenen Bereich unten.
        Assert.True(d.Boxes.Single(b => b.Label == "zzzqa-win3").Y > d.LooseTop);
        // Eine Linie je Paar: Core–sw2 (zwei Links) mit Anzahl; nur einer blockiert, die Linie bleibt normal.
        var pair = Assert.Single(d.Lines, l => d.Boxes.Single(b => b.Id == l.A).Label is "zzzqa-core1" or "zzzqa-sw2"
                                               && d.Boxes.Single(b => b.Id == l.B).Label is "zzzqa-core1" or "zzzqa-sw2");
        Assert.Equal((2, false, 1, false), (pair.Count, pair.Blocked, pair.BlockedCount, pair.Derived));
        Assert.Equal("2× (1 blockiert)", MapSvg.LineLabel(pair));
    }

    [Fact]
    public void Line_is_blocked_only_when_every_link_of_the_pair_is()
    {
        // Gegenprobe zur Zusammenfassung oben: Bleibt nur der blockierte Link, ist die Linie blockiert.
        var outputs = Scenario();
        outputs[0].Data["snmp"]!["neighbors"] = new JsonArray();
        outputs[1].Data["snmp"]!["neighbors"]!.AsArray().RemoveAt(0);
        var d = MapLayout.Build(NetworkMap.Build(outputs), "Karte");
        var core = d.Boxes.Single(b => b.Label == "zzzqa-core1").Id;
        var sw2 = d.Boxes.Single(b => b.Label == "zzzqa-sw2").Id;
        var line = Assert.Single(d.Lines, l => (l.A, l.B) == (core, sw2) || (l.A, l.B) == (sw2, core));
        Assert.Equal((1, true, 1), (line.Count, line.Blocked, line.BlockedCount));
        Assert.Null(MapSvg.LineLabel(line));
    }

    [Fact]
    public void Few_unread_leaves_stay_single()
    {
        // Gegenprobe zum Sammelkasten: höchstens MaxUnreadLeaves bleiben einzeln.
        var outputs = Scenario();
        var neighbors = outputs[1].Data["snmp"]!["neighbors"]!.AsArray();
        while (neighbors.Count > 2 + MapLayout.MaxUnreadLeaves) neighbors.RemoveAt(neighbors.Count - 1);
        var d = MapLayout.Build(NetworkMap.Build(outputs), "Karte");
        Assert.DoesNotContain(d.Boxes, b => b.Grouped > 0);
        Assert.Equal(MapLayout.MaxUnreadLeaves, d.Boxes.Count(b => b.Kind == MapNodeKind.Unread));
    }

    // ---------- Ausgaben ----------

    private DocumentModel Document(List<CollectorOutput>? outputs = null)
    {
        var o = outputs ?? Scenario();
        // Ein einzeln stehender Nachbar mit Markup im Namen (nicht im Sammelkasten): auch der sichtbare Text muss maskiert sein.
        o.Add(Snmp("192.0.2.80", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-sw3", ["bridgeMac"] = "02:00:5E:80:00:01" },
            ["ports"] = new JsonArray(Port(1, "1")),
            ["neighbors"] = new JsonArray(Lldp(1, "1", null, Hostile + "\u0001", "x\"y")),
        }));
        return DocumentBuilder.Build("ZZZ QA Kunde", o, new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));
    }

    [Fact]
    public void Html_has_the_map_inert_and_only_the_hashed_script()
    {
        var html = HtmlRenderer.Render(Document());
        var script = Assert.Single(ScriptTag().Matches(html));
        // Mit LF, auch wenn Git die Quelldatei mit CRLF auscheckt: Der Browser hasht den Text mit LF.
        Assert.DoesNotContain('\r', script.Groups[1].Value);
        Assert.Contains('\n', script.Groups[1].Value);
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script.Groups[1].Value)));
        Assert.Contains($"script-src 'sha256-{hash}'", html, StringComparison.Ordinal);
        // Gegenprobe zum Hash-Vergleich: ein verändertes Skript hätte einen anderen.
        Assert.NotEqual(hash, Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script.Groups[1].Value + " "))));
        Assert.Contains("<svg", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        // Steuerzeichen aus Gerätenamen sind im SVG (XML) ungültig.
        var svg = html[html.IndexOf("<svg", StringComparison.Ordinal)..(html.IndexOf("</svg>", StringComparison.Ordinal) + 6)];
        Assert.DoesNotContain("\u0001", svg, StringComparison.Ordinal);
        Assert.Contains("\u0001", html, StringComparison.Ordinal); // Gegenprobe: der Testname trug es wirklich
        // Klick auf ein Gerät führt zu seinem Abschnitt: data-href zeigt auf einen vorhandenen Anker.
        var href = Regex.Match(html, "data-id=\"snmp:192.0.2.1\" data-href=\"#(s\\d+)\"").Groups[1].Value;
        Assert.Matches($"<h\\d id=\"{href}\">zzzqa-core1<", html);
    }

    [Fact]
    public void Html_without_map_has_no_script() =>
        Assert.DoesNotContain("<script", HtmlRenderer.Render(DocumentBuilder.Build("ZZZ QA", [Scenario()[2]], DateTimeOffset.Now)), StringComparison.Ordinal);

    [Fact]
    public void Word_has_a_valid_svg_picture_with_png_fallback()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "map.docx");
        WordRenderer.Render(Document(), path);
        using var doc = WordprocessingDocument.Open(path, isEditable: false);
        var errors = new OpenXmlValidator().Validate(doc, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(6)));
        var main = doc.MainDocumentPart!;
        var svg = Assert.Single(main.ImageParts, p => p.ContentType == "image/svg+xml");
        var png = Assert.Single(main.ImageParts, p => p.ContentType == "image/png");
        var blip = Assert.Single(main.Document!.Descendants<DocumentFormat.OpenXml.Drawing.Blip>());
        Assert.Equal(main.GetIdOfPart(png), blip.Embed?.Value);
        Assert.Equal(main.GetIdOfPart(svg), blip.Descendants<DocumentFormat.OpenXml.Office2019.Drawing.SVG.SVGBlip>().Single().Embed?.Value);
        // Das SVG ist gültiges XML mit maskiertem Markup, das PNG ein PNG.
        using (var s = svg.GetStream())
        {
            var x = XDocument.Load(s);
            Assert.Contains(x.Descendants(), e => e.Value.Contains(Hostile, StringComparison.Ordinal));
            Assert.DoesNotContain(x.Descendants(), e => e.Name.LocalName == "script");
        }
        using (var s = png.GetStream())
        {
            var head = new byte[8];
            s.ReadExactly(head);
            Assert.Equal([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], head);
        }
        Assert.Empty(doc.GetAllParts().SelectMany(p => p.ExternalRelationships));
    }

    [Fact]
    public void Png_placeholder_has_correct_checksums()
    {
        // CRC je Block prüfen (sonst zeigen ältere Word-Versionen gar nichts).
        var png = WordRenderer.PlaceholderPng();
        var pos = 8;
        var chunks = 0;
        while (pos < png.Length)
        {
            var len = (png[pos] << 24) | (png[pos + 1] << 16) | (png[pos + 2] << 8) | png[pos + 3];
            var crc = (uint)((png[pos + 8 + len] << 24) | (png[pos + 9 + len] << 16) | (png[pos + 10 + len] << 8) | png[pos + 11 + len]);
            Assert.Equal(Crc32(png.AsSpan(pos + 4, 4 + len)), crc);
            pos += 12 + len;
            chunks++;
        }
        Assert.Equal(3, chunks);
        // Gegenprobe: ein verändertes Byte ergäbe eine andere Prüfsumme.
        Assert.NotEqual(Crc32("IEND"u8), Crc32("IENE"u8));
    }

    /// <summary>Eigene Tabellen-Variante (nicht die des Produktcodes), Polynom wie in PNG/zlib.</summary>
    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            var c = n;
            for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[n] = c;
        }
        var crc = 0xFFFFFFFFu;
        foreach (var b in data) crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFu;
    }

    [Fact]
    public void Drawio_file_is_written_with_valid_cells_and_plain_text_labels()
    {
        Directory.CreateDirectory(_dir);
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        foreach (var o in Scenario()) store.WriteRaw(o);
        var files = ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));
        Assert.NotNull(files.DrawIo);
        Assert.EndsWith(".drawio", files.DrawIo, StringComparison.Ordinal);
        var x = XDocument.Load(files.DrawIo);
        var cells = x.Descendants().Where(e => e.Attribute("id") is not null).Select(e => e.Attribute("id")!.Value).ToHashSet();
        var edges = x.Descendants("mxCell").Where(e => e.Attribute("edge")?.Value == "1").ToList();
        Assert.NotEmpty(edges);
        foreach (var e in edges)
        {
            Assert.Contains(e.Attribute("source")!.Value, cells);
            Assert.Contains(e.Attribute("target")!.Value, cells);
        }
        Assert.All(x.Descendants("mxCell").Select(e => e.Attribute("style")?.Value).OfType<string>().Where(s => s.Contains("html", StringComparison.Ordinal)),
            s => Assert.Contains("html=0", s, StringComparison.Ordinal));
        // Der Markup-Name steht lesbar im Sammelkasten-Hinweis, ohne spitze Klammern (draw.io zeigt Tooltips als HTML).
        Assert.Contains(x.Descendants("UserObject"), e => (e.Attribute("tooltip")?.Value ?? "").Contains("‹script›alert(1)‹/script›", StringComparison.Ordinal));
        Assert.DoesNotContain(x.Descendants("UserObject"), e => (e.Attribute("tooltip")?.Value ?? "").Contains('<'));
        Assert.DoesNotContain("<script", File.ReadAllText(files.DrawIo), StringComparison.Ordinal);
    }

    [Fact]
    public void Edited_drawio_is_kept_when_only_the_document_is_rewritten()
    {
        // Der Laufvergleich schreibt das Hauptdokument neu (Hinweis auf den Änderungsbericht); eine in draw.io
        // nachbearbeitete Karte darf dabei nicht verloren gehen.
        Directory.CreateDirectory(_dir);
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        foreach (var o in Scenario()) store.WriteRaw(o);
        var date = new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1));
        var drawIo = ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", date).DrawIo!;
        File.WriteAllText(drawIo, "ZZZ QA von Hand bearbeitet");
        ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", date, writeDrawIo: false);
        Assert.Equal("ZZZ QA von Hand bearbeitet", File.ReadAllText(drawIo));
        // Gegenprobe: ohne den Schalter wird die Karte wie bisher neu geschrieben.
        ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", date);
        Assert.StartsWith("<", File.ReadAllText(drawIo), StringComparison.Ordinal);
    }

    [Fact]
    public void Drawio_is_not_written_through_a_hard_link()
    {
        Directory.CreateDirectory(_dir);
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        foreach (var o in Scenario()) store.WriteRaw(o);
        var date = new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1));
        var drawIo = ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", date).DrawIo!;
        var outside = Path.Combine(_dir, "fremd.drawio");
        File.WriteAllText(outside, "ZZZ QA außerhalb");
        File.Delete(drawIo);
        TestJunction.HardLink(drawIo, outside);
        ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", date);
        Assert.Equal("ZZZ QA außerhalb", File.ReadAllText(outside));
        // Positivkontrolle: Die Karte im Laufordner ist neu geschrieben.
        Assert.StartsWith("<", File.ReadAllText(drawIo), StringComparison.Ordinal);
    }

    [Fact]
    public void No_map_chapter_and_no_drawio_without_links()
    {
        var doc = DocumentBuilder.Build("ZZZ QA", [Scenario()[2]], DateTimeOffset.Now);
        Assert.DoesNotContain(doc.Sections, s => s.Title == "Netzwerkkarte");
        Assert.Empty(doc.Figures());
        // Positivkontrolle: mit den Switches gibt es Kapitel, Tabelle und Karte.
        var full = Document();
        var map = full.Sections.Single(s => s.Title == "Netzwerkkarte");
        Assert.Single(full.Figures());
        Assert.Contains(map.Subsections, s => s.Title == "Verbindungen");
        Assert.Contains(map.Subsections, s => s.Title == "Nicht eindeutig zugeordnet");
    }

    // ---------- Fälle aus dem Review ----------

    /// <summary>Global verwaltete MAC aus dem Dokumentationsbereich (RFC 7042); 02:… ist lokal verwaltet und führt nichts zusammen.</summary>
    private static string U(int n) => $"00:00:5E:00:53:{n:X2}";

    private static CollectorOutput Proxmox(string target, string node) => new()
    {
        Collector = "proxmox", Target = target, Category = CollectorCategory.Virtualization,
        Data = new JsonObject
        {
            ["proxmox"] = new JsonObject
            {
                ["nodes"] = new JsonArray(new JsonObject
                {
                    ["name"] = node, ["network"] = new JsonArray(new JsonObject { ["iface"] = "vmbr0", ["cidr"] = target + "/24" }),
                }),
            },
        },
    };

    private static CollectorOutput Bmc(string target, string mac, string? serial) => new()
    {
        Collector = "redfish", Target = target, Category = CollectorCategory.Hardware,
        Data = new JsonObject
        {
            ["redfish"] = new JsonObject
            {
                ["systems"] = new JsonArray(new JsonObject { ["serialNumber"] = serial, ["ethernet"] = new JsonArray(new JsonObject { ["mac"] = mac }) }),
            },
        },
    };

    private static CollectorOutput Bridge(string target, string name, string mac, int[] ports, IEnumerable<JsonObject> fdb) =>
        Snmp(target, new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = name, ["bridgeMac"] = mac },
            ["ports"] = new JsonArray(ports.Select(i => (JsonNode)Port(i, $"p{i}")).ToArray()),
            ["macTable"] = new JsonArray(fdb.Select(n => (JsonNode)n).ToArray()),
        });

    [Fact]
    public void Two_standalone_proxmox_hosts_with_the_factory_name_are_two_devices()
    {
        // Beide heißen ab Werk „pve“: zwei Geräte, keine doppelte Kennung (die brach die Dokumenterzeugung ab).
        var outputs = new List<CollectorOutput> { Proxmox("192.0.2.81", "pve"), Proxmox("192.0.2.82", "pve") };
        var g = NetworkMap.Build(outputs);
        Assert.Equal(2, g.Nodes.Count(n => n.Label == "pve"));
        Assert.Equal(g.Nodes.Count, g.Nodes.Select(n => n.Id).Distinct().Count());
        // Mit einem Switch: MAC der Hosts aus seiner ARP-Tabelle, beide hängen an ihrem Port, das Dokument entsteht.
        outputs.Add(Snmp("192.0.2.1", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-core1", ["bridgeMac"] = CoreMac },
            ["ports"] = new JsonArray(Port(1, "1"), Port(2, "2")),
            ["macTable"] = new JsonArray(Fdb(U(0x81), 1), Fdb(U(0x82), 2)),
            ["arp"] = new JsonArray(new JsonObject { ["ip"] = "192.0.2.81", ["mac"] = U(0x81) }, new JsonObject { ["ip"] = "192.0.2.82", ["mac"] = U(0x82) }),
        }));
        Assert.Single(DocumentBuilder.Build("ZZZ QA", outputs, DateTimeOffset.Now).Figures());
        var g2 = NetworkMap.Build(outputs);
        Assert.Equal(["1", "2"], g2.Links.Where(l => Label(g2, l.B) == "pve").Select(l => l.PortA!).Order(StringComparer.Ordinal));
        // Gegenprobe: ohne ARP-Eintrag kennt die Karte die MAC der Hosts nicht, also keine Verbindung.
        outputs[^1].Data["snmp"]!["arp"] = new JsonArray();
        Assert.DoesNotContain(NetworkMap.Build(outputs).Links, l => l.B.StartsWith("pve:", StringComparison.Ordinal));
    }

    [Fact]
    public void Shared_virtual_macs_and_placeholder_serials_do_not_merge_servers()
    {
        // Npcap-Loopback-Adapter: auf jedem Rechner dieselbe MAC; ebenso ein kollidierender Hyper-V-MAC-Pool.
        const string npcap = "02:00:4C:4F:4F:50";
        Assert.Equal(2, NetworkMap.Build([Windows("192.0.2.21", "zzzqa-a", npcap, null), Windows("192.0.2.22", "zzzqa-b", npcap, null)]).Nodes.Count);
        Assert.Equal(2, NetworkMap.Build([Windows("192.0.2.21", "zzzqa-a", "00:15:5D:00:00:01", null),
            Windows("192.0.2.22", "zzzqa-b", "00:15:5D:00:00:01", null)]).Nodes.Count);
        Assert.Equal(2, NetworkMap.Build([Windows("192.0.2.21", "zzzqa-a", U(1), "123456789"), Windows("192.0.2.22", "zzzqa-b", U(2), "123456789")]).Nodes.Count);
        // Positivkontrollen: gleiche echte Seriennummer oder gleiche global verwaltete MAC (Windows und BMC) sind ein Gerät.
        Assert.Single(NetworkMap.Build([Windows("192.0.2.21", "zzzqa-a", npcap, "ZZZQA-SN-7"), Windows("192.0.2.22", "zzzqa-b", npcap, "ZZZQA-SN-7")]).Nodes);
        var merged = Assert.Single(NetworkMap.Build([Windows("192.0.2.21", "zzzqa-a", U(1), null), Bmc("192.0.2.121", U(1), null)]).Nodes);
        Assert.Equal("zzzqa-a", merged.Label);
    }

    [Fact]
    public void Lldp_and_cdp_from_both_sides_are_one_link()
    {
        CollectorOutput Side(string target, string name, int self, int other, string otherName, string local, string remote, string otherIp) =>
            Snmp(target, new JsonObject
            {
                ["system"] = new JsonObject { ["name"] = name, ["bridgeMac"] = U(self) },
                ["ports"] = new JsonArray(Port(1, local), Port(2, local + "-2")),
                ["neighbors"] = new JsonArray(
                    Lldp(1, local, U(other), otherName, remote),
                    Lldp(1, local, null, otherName + ".zzzqa.test", "GigabitEthernet" + remote, "CDP", otherIp)),
            });
        var a = Side("192.0.2.31", "zzzqa-a", 0x31, 0x32, "zzzqa-b", "Gi1/0/1", "Gi2/0/1", "192.0.2.32");
        var b = Side("192.0.2.32", "zzzqa-b", 0x32, 0x31, "zzzqa-a", "Gi2/0/1", "Gi1/0/1", "192.0.2.31");
        var link = Assert.Single(NetworkMap.Build([a, b]).Links);
        Assert.Equal((MapLinkSource.Lldp, true), (link.Source, link.BothSides));

        // Gegenprobe: ein zweiter Link an einem anderen Port bleibt eigener Link.
        a.Data["snmp"]!["neighbors"]!.AsArray().Add(Lldp(2, "Gi1/0/1-2", U(0x32), "zzzqa-b", "Gi2/0/1-2"));
        b.Data["snmp"]!["neighbors"]!.AsArray().Add(Lldp(2, "Gi2/0/1-2", U(0x31), "zzzqa-a", "Gi1/0/1-2"));
        Assert.Equal(2, NetworkMap.Build([a, b]).Links.Count(l => l.BothSides));
    }

    [Fact]
    public void Chain_of_switches_without_lldp_is_found_from_the_mac_tables()
    {
        // s3 – s1 – s2 ohne LLDP. s2 sieht s1 und s3 am selben Port, s3 ebenso s1 und s2; hinter s2 drei Endgeräte.
        List<CollectorOutput> Chain(bool s3SeesS1)
        {
            var endpoints = Enumerable.Range(1, 3).Select(Mac).ToList();
            var s3 = new List<JsonObject> { Fdb(U(0x42), 31) };
            if (s3SeesS1) s3.Add(Fdb(U(0x41), 31));
            return
            [
                Bridge("192.0.2.41", "zzzqa-s1", U(0x41), [12, 13], [Fdb(U(0x42), 12), Fdb(U(0x43), 13), .. endpoints.Select(m => Fdb(m, 12))]),
                Bridge("192.0.2.42", "zzzqa-s2", U(0x42), [21, 22], [Fdb(U(0x41), 21), Fdb(U(0x43), 21), .. endpoints.Select(m => Fdb(m, 22))]),
                Bridge("192.0.2.43", "zzzqa-s3", U(0x43), [31], [.. s3, .. endpoints.Select(m => Fdb(m, 31))]),
            ];
        }
        var g = NetworkMap.Build(Chain(s3SeesS1: true));
        Assert.Empty(g.Ambiguous);
        Assert.Equal(2, g.Links.Count);
        var s12 = Link(g, "zzzqa-s1", "zzzqa-s2");
        var s13 = Link(g, "zzzqa-s1", "zzzqa-s3");
        Assert.All(new[] { s12, s13 }, l => Assert.Equal((true, (string?)null), (l.BothSides, l.Note)));
        Assert.Equal(["p12", "p21"], new[] { s12.PortA!, s12.PortB! }.Order(StringComparer.Ordinal));
        // Endgeräte nur an s2, nicht noch einmal an den Switch-Verbindungen von s1 und s3.
        Assert.Equal((0, 3, 0), (g.Nodes.Single(n => n.Label == "zzzqa-s1").Endpoints, g.Nodes.Single(n => n.Label == "zzzqa-s2").Endpoints,
            g.Nodes.Single(n => n.Label == "zzzqa-s3").Endpoints));

        // Gegenprobe: Kennt s3 die MAC von s1 nicht, lässt sich s2 nicht sicher zuordnen. Dann ein Hinweis, nie eine falsche Linie.
        var g2 = NetworkMap.Build(Chain(s3SeesS1: false));
        Assert.Contains(g2.Ambiguous, a => a.Device == "zzzqa-s2");
        Assert.DoesNotContain(g2.Links, l => new[] { Label(g2, l.A), Label(g2, l.B) }.Order(StringComparer.Ordinal).SequenceEqual(["zzzqa-s2", "zzzqa-s3"]));
    }

    [Fact]
    public void Port_reported_as_ifindex_is_recognised()
    {
        // Juniper meldet die LLDP-Port-ID als ifIndex („523“); die Gegenseite kennt den Port als ge-0/0/1.
        var ex = Snmp("192.0.2.51", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-ex", ["bridgeMac"] = U(0x51) },
            ["ports"] = new JsonArray(Port(523, "ge-0/0/1")),
            ["neighbors"] = new JsonArray(Lldp(523, "ge-0/0/1", U(0x52), "zzzqa-b", "Gi1/0/1")),
        });
        var b = Snmp("192.0.2.52", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-b", ["bridgeMac"] = U(0x52) },
            ["ports"] = new JsonArray(Port(1, "Gi1/0/1")),
            ["neighbors"] = new JsonArray(Lldp(1, "Gi1/0/1", U(0x51), "zzzqa-ex", "523")),
        });
        var link = Assert.Single(NetworkMap.Build([ex, b]).Links);
        Assert.True(link.BothSides);
        Assert.Equal(["Gi1/0/1", "ge-0/0/1"], new[] { link.PortA!, link.PortB! }.Order(StringComparer.Ordinal));
        // Gegenprobe: eine andere Zahl ist ein anderer Port.
        b.Data["snmp"]!["neighbors"]![0]!["port"] = "524";
        Assert.Equal(2, NetworkMap.Build([ex, b]).Links.Count);
    }

    [Fact]
    public void Unread_neighbor_via_lldp_and_cdp_on_one_port_is_one_box()
    {
        var sw = Snmp("192.0.2.61", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "zzzqa-sw", ["bridgeMac"] = U(0x61) },
            ["ports"] = new JsonArray(Port(1, "Gi1"), Port(2, "Gi2")),
            ["neighbors"] = new JsonArray(Lldp(1, "Gi1", U(0x6A), "zzzqa-ap1", "eth0"), Lldp(1, "Gi1", null, "zzzqa-ap1.zzzqa.test", "eth0", "CDP")),
        });
        var g = NetworkMap.Build([sw]);
        Assert.Single(g.Nodes, n => n.Kind == MapNodeKind.Unread);
        Assert.Equal(MapLinkSource.Lldp, Assert.Single(g.Links).Source);
        // Gegenprobe: derselbe Name an einem anderen Port ist ein eigenes Gerät (nie nur über den Namen).
        sw.Data["snmp"]!["neighbors"]![1]!["ifIndex"] = 2;
        sw.Data["snmp"]!["neighbors"]![1]!["localPort"] = "Gi2";
        Assert.Equal(2, NetworkMap.Build([sw]).Nodes.Count(n => n.Kind == MapNodeKind.Unread));
    }

    [Fact]
    public void Windows_server_with_snmp_service_keeps_its_windows_identity()
    {
        var win = Windows("192.0.2.71", "zzzqa-srv", U(0x71), null);
        var snmp = Snmp("192.0.2.71", new JsonObject
        {
            ["system"] = new JsonObject { ["name"] = "ZZZQA-SNMPNAME" },
            ["ports"] = new JsonArray(new JsonObject { ["ifIndex"] = 1, ["name"] = "eth0", ["mac"] = U(0x71) }),
        });
        var node = Assert.Single(NetworkMap.Build([win, snmp]).Nodes);
        Assert.Equal(("zzzqa-srv", MapNodeKind.Server, "windows:192.0.2.71"), (node.Label, node.Kind, node.Key));
        // Gegenprobe: mit Bridge-Daten ist es ein Switch, dann bestimmt SNMP.
        snmp.Data["snmp"]!["system"]!["bridgeMac"] = U(0x72);
        node = Assert.Single(NetworkMap.Build([win, snmp]).Nodes);
        Assert.Equal(("ZZZQA-SNMPNAME", MapNodeKind.Network), (node.Label, node.Kind));
    }

    [Fact]
    public void Hyper_v_vm_macs_are_neither_endpoints_nor_an_unmanaged_switch()
    {
        List<CollectorOutput> Site(bool hyperV)
        {
            var host = Windows("192.0.2.91", "zzzqa-hv", U(0x91), null);
            if (hyperV) host.Data["hyperV"] = new JsonObject();
            var sw = Bridge("192.0.2.90", "zzzqa-sw", U(0x90), [1, 2],
                [Fdb(U(0x91), 1), .. Enumerable.Range(1, 6).Select(i => Fdb($"00:15:5D:00:00:{i:X2}", 1)), Fdb(Mac(1), 2)]);
            return [host, sw];
        }
        var g = NetworkMap.Build(Site(hyperV: true));
        Assert.Null(Link(g, "zzzqa-sw", "zzzqa-hv").Note);
        Assert.Equal(1, g.Nodes.Single(n => n.Label == "zzzqa-sw").Endpoints);
        // Gegenprobe: ohne Hyper-V gelten die sechs als fremde Geräte hinter dem Port.
        var g2 = NetworkMap.Build(Site(hyperV: false));
        Assert.Contains("6 weiteren MAC-Adressen", Link(g2, "zzzqa-sw", "zzzqa-hv").Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Emoji_in_names_survive_and_are_never_split()
    {
        Assert.Equal("a😀b&lt;", MapSvg.E("a😀b<"));
        Assert.Equal("ab", MapSvg.E("a\uD83Db")); // einzelnes Surrogat: kein gültiges XML
        Assert.Equal(new string('x', 22) + "…", MapSvg.Cut(new string('x', 22) + "😀yyyy", 24));
        // Gegenprobe: ohne Emoji an der Schnittstelle bleibt die volle Länge.
        Assert.Equal(new string('x', 23) + "…", MapSvg.Cut(new string('x', 30), 24));
    }

    [GeneratedRegex("<script>(.*?)</script>", RegexOptions.Singleline)]
    private static partial Regex ScriptTag();
}
