using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Snmp;
using Lextm.SharpSnmpLib;

namespace ItDoku.Tests;

/// <summary>
/// SNMP-Collector gegen den lokalen <see cref="SnmpTestAgent"/> mit einem erfundenen Switch (zzzqa-sw1): Systemdaten,
/// Module, Ports, VLANs, LAG, MAC-Tabelle, LLDP/CDP, Adressen, ARP, Routen und PoE; dazu Zuordnung zu Zielen, Prüfregeln
/// der Profile und das Kapitel im Dokument. Lauf über den Runner (Reihenfolge, keine Antwort, Sperren) siehe
/// <see cref="CollectionRunnerTests"/>. Nicht lokal testbar: echte Geräte (herstellereigene Abweichungen in Q-BRIDGE,
/// LLDP-Portzuordnung, PoE-Gruppen bei Stacks, Paketgrößen).
/// </summary>
public sealed class SnmpCollectorTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal const string Community = "zzzqa-community-sw";
    internal const string User = "zzzqa-doku";
    internal const string AuthPass = "zzzqa-auth-passphrase";
    internal const string PrivPass = "zzzqa-priv-passphrase";

    private const string SysDescr = "1.3.6.1.2.1.1.1.0";
    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string SysUpTime = "1.3.6.1.2.1.1.3.0";
    private const string SysContact = "1.3.6.1.2.1.1.4.0";
    internal const string SysName = "1.3.6.1.2.1.1.5.0";
    private const string SysLocation = "1.3.6.1.2.1.1.6.0";
    internal const string BridgeAddress = "1.3.6.1.2.1.17.1.1.0";
    internal static readonly byte[] BridgeMac = [0x02, 0x00, 0x5E, 0xAA, 0x00, 0x01];

    private const string If = "1.3.6.1.2.1.2.2.1";
    private const string IfX = "1.3.6.1.2.1.31.1.1.1";
    private const string Ent = "1.3.6.1.2.1.47.1.1.1.1";
    private const string BasePort = "1.3.6.1.2.1.17.1.4.1.2";
    private const string Stp = "1.3.6.1.2.1.17.2";
    private const string VlanStatic = "1.3.6.1.2.1.17.7.1.4.3.1";
    private const string VlanCurrent = "1.3.6.1.2.1.17.7.1.4.2.1";
    private const string Pvid = "1.3.6.1.2.1.17.7.1.4.5.1.1";
    private const string QFdb = "1.3.6.1.2.1.17.7.1.2.2.1.2";
    private const string Lag = "1.2.840.10006.300.43.1.2.1.1.13";
    private const string LldpRem = "1.0.8802.1.1.2.1.4.1.1";
    private const string LldpLoc = "1.0.8802.1.1.2.1.3.7.1";
    private const string LldpMan = "1.0.8802.1.1.2.1.4.2.1.3";
    private const string Cdp = "1.3.6.1.4.1.9.9.23.1.2.1.1";
    private const string IpAddr = "1.3.6.1.2.1.4.20.1";
    private const string Arp = "1.3.6.1.2.1.4.22.1.2";
    private const string CidrRoute = "1.3.6.1.2.1.4.24.4.1";
    private const string OldRoute = "1.3.6.1.2.1.4.21.1";
    private const string PoePort = "1.3.6.1.2.1.105.1.1.1";
    // pethMainPseEntry (pethMainPseTable 105.1.3.1, Eintrag .1): wörtlich aus der MIB, nicht aus dem Code übernommen.
    private const string PoeMain = "1.3.6.1.2.1.105.1.3.1.1";

    // Köder außerhalb der freigegebenen Bäume (USM-Tabelle, herstellereigener Bereich): dürfen nie gelesen werden.
    private const string DecoyUsm = "1.3.6.1.6.3.15.1.2.2.1.2.1";
    private const string DecoyVendor = "1.3.6.1.4.1.9.2.1.1.0";
    private const string DecoyText = "zzzqa-geheim-koeder";

    internal static TransportSettings Transport(MemoryAuditSink? audit = null) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(5) };

    internal static CredentialProfile V2(string community = Community, string name = "ZZZ QA SNMP v2c") =>
        new() { Name = name, Kind = CredentialKind.SnmpCommunity, Secret = CredentialProfile.ToSecure(community) };

    internal static CredentialProfile V3(string user = User, string name = "ZZZ QA SNMP v3") =>
        new()
        {
            Name = name, Kind = CredentialKind.SnmpV3, UserName = user, Secret = CredentialProfile.ToSecure(AuthPass),
            PrivacySecret = CredentialProfile.ToSecure(PrivPass), SnmpAuth = SnmpAuthProtocol.Sha256, SnmpPriv = SnmpPrivProtocol.Aes128,
        };

    /// <summary>Nur Systemdaten (für Lauf- und Planungstests).</summary>
    internal static SnmpTestAgent MinimalAgent(bool bridgeMac = true)
    {
        var agent = new SnmpTestAgent(Community).SetText(SysName, "zzzqa-sw1").AddUser(User, AuthPass, PrivPass);
        if (bridgeMac) agent.SetBytes(BridgeAddress, BridgeMac);
        return agent;
    }

    /// <summary>
    /// Erfundener Switch: ifIndex 1–3 Ethernet (Bridge-Ports 1–3), 10 VLAN-Schnittstelle, 100 Port-Channel.
    /// VLAN 10 untagged an Port 1 und 3, VLANs 20–22 tagged an Port 1 und 2; Port 2 im Port-Channel; LLDP an Port 1
    /// (über den Namen zugeordnet) und Port 2 (über die Bridge-Port-Nummer), CDP an Port 3.
    /// </summary>
    internal static SnmpTestAgent Switch()
    {
        var a = MinimalAgent()
            .SetText(SysDescr, "zzzqa Switch OS 17.9")
            .SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2695")
            .SetTimeTicks(SysUpTime, 8_640_099) // 1 Tag und 0,99 s: ganze Sekunden, abgeschnitten
            .SetText(SysContact, "zzzqa-netz@example.test")
            .SetText(SysLocation, "zzzqa Serverraum");

        // ENTITY-MIB: Chassis, Modul, Netzteil werden übernommen, Port (10) und Sensor (8) nicht.
        a.SetInteger($"{Ent}.5.1", 3).SetInteger($"{Ent}.5.2", 9).SetInteger($"{Ent}.5.3", 6).SetInteger($"{Ent}.5.4", 10).SetInteger($"{Ent}.5.5", 8);
        a.SetText($"{Ent}.2.1", "zzzqa Chassis").SetText($"{Ent}.7.1", "zzzqa-chassis-1").SetText($"{Ent}.13.1", "zzzqa-C9300")
            .SetText($"{Ent}.11.1", "ZZZQA0001").SetText($"{Ent}.10.1", "17.9.4").SetText($"{Ent}.9.1", "1.2").SetText($"{Ent}.8.1", "V01");
        a.SetText($"{Ent}.7.2", "zzzqa-modul-1").SetText($"{Ent}.13.2", "zzzqa-NM-8X").SetText($"{Ent}.11.2", "ZZZQA0002");
        a.SetText($"{Ent}.7.3", "zzzqa-netzteil-1").SetText($"{Ent}.13.3", "zzzqa-PWR-715").SetText($"{Ent}.11.3", "ZZZQA0003");
        a.SetText($"{Ent}.7.4", "zzzqa-entity-port").SetText($"{Ent}.7.5", "zzzqa-entity-sensor");

        // IF-MIB
        foreach (var (i, d, t) in new[] { (1, "zzzqa GigabitEthernet1/0/1", 6), (2, "zzzqa TenGigabitEthernet1/0/2", 6), (3, "zzzqa GigabitEthernet1/0/3", 6),
                     (10, "zzzqa Vlan10", 136), (100, "zzzqa Port-channel1", 161) })
            a.SetText($"{If}.2.{i}", d).SetInteger($"{If}.3.{i}", t);
        a.SetText($"{IfX}.1.1", "Gi1/0/1").SetText($"{IfX}.1.2", "Te1/0/2").SetText($"{IfX}.1.10", "Vl10").SetText($"{IfX}.1.100", "Po1"); // Port 3 ohne ifName
        a.SetGauge32($"{If}.5.1", 1_000_000_000).SetGauge32($"{If}.5.2", uint.MaxValue).SetGauge32($"{If}.5.3", 100_000_000);
        a.SetGauge32($"{IfX}.15.1", 1000).SetGauge32($"{IfX}.15.2", 10_000); // Port 3 ohne ifHighSpeed: aus ifSpeed
        a.SetBytes($"{If}.6.1", [0x02, 0x00, 0x5E, 0xAA, 0x01, 0x01]);
        a.SetInteger($"{If}.7.1", 1).SetInteger($"{If}.7.2", 1).SetInteger($"{If}.7.3", 2).SetInteger($"{If}.7.10", 1);
        a.SetInteger($"{If}.8.1", 1).SetInteger($"{If}.8.2", 1).SetInteger($"{If}.8.3", 2).SetInteger($"{If}.8.10", 1);
        a.SetText($"{IfX}.18.1", "zzzqa Uplink");

        // BRIDGE-MIB: Bridge-Port → ifIndex
        a.SetInteger($"{BasePort}.1", 1).SetInteger($"{BasePort}.2", 2).SetInteger($"{BasePort}.3", 3);
        // STP: Root ist der Core (Priorität 4096), Root-Port Bridge-Port 1, Port 2 blockiert, Port 3 weiterleitend
        a.SetInteger($"{Stp}.2.0", 32768).SetBytes($"{Stp}.5.0", [0x10, 0x00, 0x02, 0x00, 0x5E, 0xBB, 0x00, 0x01])
            .SetInteger($"{Stp}.6.0", 4).SetInteger($"{Stp}.7.0", 1);
        a.SetInteger($"{Stp}.15.1.3.1", 5).SetInteger($"{Stp}.15.1.3.2", 2).SetInteger($"{Stp}.15.1.3.3", 5);

        // Q-BRIDGE: Byte 0, höchstes Bit = Bridge-Port 1
        a.SetText($"{VlanStatic}.1.10", "zzzqa-daten").SetBytes($"{VlanStatic}.2.10", [0xA0]).SetBytes($"{VlanStatic}.4.10", [0xA0]);
        foreach (var vid in new[] { 20, 21, 22 })
            a.SetText($"{VlanStatic}.1.{vid}", $"zzzqa-vlan{vid}").SetBytes($"{VlanStatic}.2.{vid}", [0xC0]).SetBytes($"{VlanStatic}.4.{vid}", [0x00]);
        a.SetInteger($"{Pvid}.1", 10).SetInteger($"{Pvid}.2", 1).SetInteger($"{Pvid}.3", 10);

        // LAG: 1 = sich selbst (keine Aggregation), 2 in Po1, 3 = 0 (keine)
        a.SetInteger($"{Lag}.1", 1).SetInteger($"{Lag}.2", 100).SetInteger($"{Lag}.3", 0);

        // MAC-Tabelle (FDB-ID.MAC): zwei an Port 1, eine an Port 2, eine an Bridge-Port 0 (eigene Adresse, nicht zählen)
        a.SetInteger($"{QFdb}.10.2.0.0.0.0.1", 1).SetInteger($"{QFdb}.10.2.0.0.0.0.2", 1).SetInteger($"{QFdb}.20.2.0.0.0.0.3", 2)
            .SetInteger($"{QFdb}.10.2.0.0.0.0.4", 0);

        // LLDP-Nachbar 1: lokaler Port 51 (keine Bridge-Port-Nummer), zugeordnet über den Namen „Gi1/0/1“
        a.SetInteger($"{LldpRem}.4.0.51.1", 4).SetBytes($"{LldpRem}.5.0.51.1", [0x02, 0x00, 0x5E, 0xBB, 0x00, 0x01])
            .SetInteger($"{LldpRem}.6.0.51.1", 5).SetText($"{LldpRem}.7.0.51.1", "zzzqa-ge-0/0/1")
            .SetText($"{LldpRem}.9.0.51.1", "zzzqa-core1").SetText($"{LldpRem}.10.0.51.1", "zzzqa Core OS");
        a.SetText($"{LldpLoc}.3.51", "Gi1/0/1");
        a.SetInteger($"{LldpMan}.0.51.1.1.4.192.0.2.1", 2);
        // LLDP-Nachbar 2: lokaler Port 2 ohne Namen (Bridge-Port 2), Chassis lokal, Port-ID als MAC → Beschreibung; nur IPv6-Adresse
        a.SetInteger($"{LldpRem}.4.0.2.7", 7).SetText($"{LldpRem}.5.0.2.7", "zzzqa-ap-chassis")
            .SetInteger($"{LldpRem}.6.0.2.7", 3).SetBytes($"{LldpRem}.7.0.2.7", [0x02, 0x00, 0x5E, 0xCC, 0x00, 0x07])
            .SetText($"{LldpRem}.8.0.2.7", "zzzqa-eth0");
        a.SetInteger($"{LldpMan}.0.2.7.2.16.253.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7", 2);

        // CDP an ifIndex 3
        a.SetText($"{Cdp}.6.3.1", "zzzqa-phone1").SetInteger($"{Cdp}.3.3.1", 1).SetBytes($"{Cdp}.4.3.1", [192, 0, 2, 50])
            .SetText($"{Cdp}.7.3.1", "Port 1").SetText($"{Cdp}.8.3.1", "zzzqa IP Phone");

        // IP-Adressen, ARP, Routen
        a.SetInteger($"{IpAddr}.2.192.0.2.10", 10).SetIp($"{IpAddr}.3.192.0.2.10", "255.255.255.0");
        a.SetInteger("1.3.6.1.2.1.4.1.0", 2); // ipForwarding: routet nicht
        a.SetBytes($"{Arp}.10.192.0.2.20", [0x02, 0x00, 0x5E, 0xDD, 0x00, 0x20]);
        a.SetInteger($"{CidrRoute}.5.0.0.0.0.0.0.0.0.0.192.0.2.1", 10).SetInteger($"{CidrRoute}.7.0.0.0.0.0.0.0.0.0.192.0.2.1", 3);
        a.SetInteger($"{CidrRoute}.5.192.0.2.0.255.255.255.0.0.0.0.0.0", 10).SetInteger($"{CidrRoute}.7.192.0.2.0.255.255.255.0.0.0.0.0.0", 2);

        // PoE: eine Gruppe, Port 1 liefert Strom (Klasse 2), Port 2 sucht
        a.SetInteger($"{PoePort}.6.1.1", 3).SetInteger($"{PoePort}.10.1.1", 3).SetInteger($"{PoePort}.6.1.2", 2);
        a.SetGauge32($"{PoeMain}.2.1", 370).SetGauge32($"{PoeMain}.4.1", 15);

        a.SetText(DecoyUsm, DecoyText).SetText(DecoyVendor, DecoyText);
        return a;
    }

    [Fact]
    public async Task Poe_main_table_is_walked_in_single_steps()
    {
        // pethMainPse hat meist eine Zeile und dahinter kaum noch etwas in mib-2: Ein Überhang von 19 Objekten reichte
        // bis in den Herstellerbaum. Köder in Net-SNMP extTable (führt Befehle aus) kurz hinter der Tabelle.
        const string extCommand = "1.3.6.1.4.1.2021.8.1.101.1";
        var a = MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.99999.1");
        a.SetInteger($"{PoePort}.6.1.1", 3).SetInteger($"{PoePort}.10.1.1", 3);
        // Die Porttabelle hat genug Spalten hinter .10, damit deren Überhang in ihr bleibt (sonst träfe er den Köder).
        foreach (var col in new[] { 11, 12, 13, 14 })
            foreach (var port in Enumerable.Range(1, 6))
                a.SetInteger($"{PoePort}.{col}.1.{port}", 1);
        a.SetGauge32($"{PoeMain}.2.1", 370).SetGauge32($"{PoeMain}.4.1", 15).SetInteger($"{PoeMain}.5.1", 80);
        // Harmloses Objekt davor: Der CDP-Walk einer leeren Tabelle holt genau ein Objekt hinter 9.9.23, das soll nicht der Köder sein.
        a.SetText("1.3.6.1.4.1.1000.1.0", "zzzqa-fuell").SetText(extCommand, DecoyText);
        await using (a)
        {
            var (snmp, _) = await Read(a);

            var budget = snmp["poeBudget"]![0]!;
            Assert.Equal((370, 15), ((int?)budget["powerW"], (int?)budget["consumptionW"]));
            // Der Walk ging wirklich über die Tabelle hinaus (Spalte 5 als Überhang) …
            Assert.Contains($"{PoeMain}.5.1", a.Served);
            // … aber nicht weiter.
            Assert.DoesNotContain(extCommand, a.Served);
        }
    }

    internal static (CollectContext Ctx, CollectorOutput Output) Context(CredentialProfile profile, RunShared? shared = null, MemoryAuditSink? audit = null,
        string address = "127.0.0.1")
    {
        var output = new CollectorOutput { Collector = "snmp", Target = address, Category = CollectorCategory.Network };
        return (new CollectContext(new Target { Address = address }, profile, Transport(audit), output, _ => { }, Ct, shared: shared), output);
    }

    private static async Task<(JsonObject Data, CollectorOutput Output)> Read(SnmpTestAgent agent, CredentialProfile? profile = null, MemoryAuditSink? audit = null)
    {
        var (ctx, output) = Context(profile ?? V2(), audit: audit);
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return ((JsonObject)output.Data["snmp"]!, output);
    }

    private static JsonObject Port(JsonObject data, int ifIndex) =>
        data["ports"]!.AsArray().OfType<JsonObject>().Single(p => (int?)p["ifIndex"] == ifIndex);

    private static int[] Ints(JsonNode? list) => list is null ? [] : list.AsArray().Select(n => (int)n!).ToArray();

    // ---------- Lesen ----------

    [Fact]
    public async Task Switch_system_data_and_modules_are_read()
    {
        await using var agent = Switch();
        var (data, output) = await Read(agent);

        // Ohne Fehler in einem Teilschritt: sonst bestünden die „nicht übernommen“-Prüfungen unten auch bei einem Absturz.
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.Equal("v2c", (string?)data["version"]);
        var sys = data["system"]!;
        Assert.Equal("zzzqa-sw1", (string?)sys["name"]);
        Assert.Equal("zzzqa Switch OS 17.9", (string?)sys["description"]);
        Assert.Equal("zzzqa Serverraum", (string?)sys["location"]);
        Assert.Equal("zzzqa-netz@example.test", (string?)sys["contact"]);
        Assert.Equal(86400L, (long?)sys["uptimeSeconds"]);
        Assert.Equal("1.3.6.1.4.1.9.1.2695", (string?)sys["objectId"]);
        Assert.Equal("Cisco", (string?)sys["vendor"]);
        Assert.Equal("02:00:5E:AA:00:01", (string?)sys["bridgeMac"]);

        var entities = data["entities"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(["chassis", "module", "powerSupply"], entities.Select(e => (string?)e["class"]));
        var chassis = entities[0];
        Assert.Equal(("zzzqa-chassis-1", "zzzqa-C9300", "ZZZQA0001"), ((string?)chassis["name"], (string?)chassis["model"], (string?)chassis["serial"]));
        Assert.Equal(("17.9.4", "1.2", "V01"), ((string?)chassis["software"], (string?)chassis["firmware"], (string?)chassis["hardware"]));
        Assert.Equal("ZZZQA0003", (string?)entities[2]["serial"]);
        var all = data.ToJsonString();
        Assert.DoesNotContain("zzzqa-entity-port", all, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-entity-sensor", all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Switch_ports_vlans_lag_and_mac_counts_are_read()
    {
        await using var agent = Switch();
        var (data, output) = await Read(agent);
        Assert.Equal(CollectStatus.Ok, output.Status);

        Assert.Equal([1, 2, 3, 10, 100], data["ports"]!.AsArray().Select(p => (int)p!["ifIndex"]!));
        var p1 = Port(data, 1);
        var p2 = Port(data, 2);
        var p3 = Port(data, 3);
        Assert.Equal("Gi1/0/1", (string?)p1["name"]);
        Assert.Equal("zzzqa GigabitEthernet1/0/3", (string?)p3["name"]); // ohne ifName: ifDescr
        Assert.Equal("zzzqa Uplink", (string?)p1["alias"]);
        Assert.Equal(1000L, (long?)p1["speedMbps"]);
        Assert.Equal(10_000L, (long?)p2["speedMbps"]); // ifHighSpeed vor dem übergelaufenen ifSpeed
        Assert.Equal(100L, (long?)p3["speedMbps"]); // ohne ifHighSpeed: ifSpeed / 1 000 000
        Assert.Equal(("up", "up"), ((string?)p1["admin"], (string?)p1["oper"]));
        Assert.Equal(("down", "down"), ((string?)p3["admin"], (string?)p3["oper"]));
        Assert.Equal("02:00:5E:AA:01:01", (string?)p1["mac"]);
        Assert.Equal(6, (int?)p1["type"]);

        // VLANs über Bridge-Port → ifIndex
        Assert.Equal([10], Ints(p1["untaggedVlans"]));
        Assert.Equal([20, 21, 22], Ints(p1["taggedVlans"]));
        Assert.Empty(Ints(p2["untaggedVlans"]));
        Assert.Equal([20, 21, 22], Ints(p2["taggedVlans"]));
        Assert.Equal([10], Ints(p3["untaggedVlans"]));
        Assert.Empty(Ints(p3["taggedVlans"]));
        Assert.Equal((10, 1, 10), ((int?)p1["pvid"], (int?)p2["pvid"], (int?)p3["pvid"]));
        var vlans = data["vlans"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal([10, 20, 21, 22], vlans.Select(v => (int)v["id"]!));
        Assert.Equal(("zzzqa-daten", 2, 0), ((string?)vlans[0]["name"], (int?)vlans[0]["untaggedPorts"], (int?)vlans[0]["taggedPorts"]));
        Assert.Equal((0, 2), ((int?)vlans[1]["untaggedPorts"], (int?)vlans[1]["taggedPorts"]));

        // LAG: nur Port 2 ist Mitglied; „sich selbst“ und 0 heißen keine Aggregation
        Assert.Equal(100, (int?)p2["lag"]);
        Assert.Null(p1["lag"]);
        Assert.Null(p3["lag"]);
        Assert.Equal([2], Ints(Port(data, 100)["lagMembers"]));

        // MAC-Zählung je Port; der Eintrag an Bridge-Port 0 zählt nicht
        Assert.Equal(2, (int?)p1["macCount"]);
        Assert.Equal(1, (int?)p2["macCount"]);
        Assert.Null(p3["macCount"]);
        var macs = data["macTable"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(3, macs.Count);
        Assert.Contains(macs, m => (string?)m["mac"] == "02:00:00:00:00:03" && (int?)m["fdbId"] == 20 && (int?)m["ifIndex"] == 2);
        Assert.DoesNotContain(macs, m => (string?)m["mac"] == "02:00:00:00:00:04");

        // Spanning Tree: nur der blockierte Port trägt einen Zustand, der Root-Port als ifIndex
        Assert.Equal("blocking", (string?)p2["stp"]);
        Assert.Null(p1["stp"]);
        Assert.Null(p3["stp"]);
        var stp = data["stp"]!;
        Assert.Equal(("02:00:5E:BB:00:01", 4096, 32768), ((string?)stp["rootBridge"], (int?)stp["rootPriority"], (int?)stp["priority"]));
        Assert.Equal((false, 1, 4, 1), ((bool?)stp["isRoot"], (int?)stp["rootPortIfIndex"], (int?)stp["rootCost"], (int?)stp["blockedPorts"]));
        Assert.Equal(NetworkMapSettings.DefaultUplinkMacs, (int?)data["uplinkMacs"]);
    }

    [Fact]
    public async Task Uplink_threshold_of_the_project_is_kept_in_the_raw_data()
    {
        await using var agent = MinimalAgent();
        var (ctx, output) = Context(V2());
        ctx = new CollectContext(ctx.Target, ctx.Credential, ctx.Transport, output, _ => { }, Ct) { Map = new NetworkMapSettings { UplinkMacs = 9 } };
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        Assert.Equal(9, (int?)output.Data["snmp"]!["uplinkMacs"]);
    }

    [Fact]
    public async Task Stp_root_and_missing_stp()
    {
        // Root-Port 0 heißt: dieses Gerät ist die Root-Bridge.
        await using (var root = MinimalAgent().SetBytes($"{Stp}.5.0", [0x80, 0x00, .. BridgeMac]).SetInteger($"{Stp}.7.0", 0))
        {
            var (data, _) = await Read(root);
            Assert.True((bool?)data["stp"]!["isRoot"]);
            Assert.Null(data["stp"]!["rootPortIfIndex"]);
        }
        // Global abgeschaltet: eigene Bridge als Root und Root-Port 0, aber alle Ports „disabled“: keine Root-Bridge.
        await using (var off = MinimalAgent().SetBytes($"{Stp}.5.0", [0x80, 0x00, .. BridgeMac]).SetInteger($"{Stp}.7.0", 0)
                         .SetInteger($"{Stp}.15.1.3.1", 1).SetInteger($"{Stp}.15.1.3.2", 1))
        {
            var (data, _) = await Read(off);
            Assert.Null(data["stp"]);
        }
        // Gegenprobe: ohne dot1dStpDesignatedRoot kein STP-Eintrag.
        await using (var none = MinimalAgent())
        {
            var (data, _) = await Read(none);
            Assert.Null(data["stp"]);
            // Ebenso ohne ipForwarding kein Eintrag (die logische Ansicht entscheidet dann nach den Adressen).
            Assert.Null(data["ipForwarding"]);
        }
    }

    [Fact]
    public async Task Switch_neighbors_addresses_routes_and_poe_are_read()
    {
        await using var agent = Switch();
        var (data, output) = await Read(agent);
        Assert.Equal(CollectStatus.Ok, output.Status);

        var neighbors = data["neighbors"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(3, neighbors.Count);
        var core = neighbors.Single(n => (string?)n["name"] == "zzzqa-core1");
        Assert.Equal(("LLDP", 1, "Gi1/0/1"), ((string?)core["protocol"], (int?)core["ifIndex"], (string?)core["localPort"]));
        Assert.Equal("02:00:5E:BB:00:01", (string?)core["chassisId"]);
        Assert.Equal("zzzqa-ge-0/0/1", (string?)core["port"]);
        Assert.Equal("192.0.2.1", (string?)core["address"]); // aus dem Index der Adresstabelle
        Assert.Equal("zzzqa Core OS", (string?)core["description"]);
        var ap = neighbors.Single(n => (string?)n["chassisId"] == "zzzqa-ap-chassis");
        Assert.Null(ap["name"]);
        Assert.Equal((2, "Te1/0/2"), ((int?)ap["ifIndex"], (string?)ap["localPort"])); // über Bridge-Port 2
        Assert.Equal("zzzqa-eth0", (string?)ap["port"]); // Port-ID ist eine MAC: Beschreibung statt MAC
        Assert.Null(ap["address"]); // nur IPv6 bekannt: keine (falsch gelesene) Adresse
        var phone = neighbors.Single(n => (string?)n["protocol"] == "CDP");
        Assert.Equal(("zzzqa-phone1", 3, "Port 1", "192.0.2.50"), ((string?)phone["name"], (int?)phone["ifIndex"], (string?)phone["port"], (string?)phone["address"]));
        Assert.Equal("zzzqa IP Phone", (string?)phone["description"]);
        Assert.Equal(["zzzqa-core1 (zzzqa-ge-0/0/1)"], Port(data, 1)["neighbors"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(["zzzqa-ap-chassis (zzzqa-eth0)"], Port(data, 2)["neighbors"]!.AsArray().Select(n => (string?)n));
        Assert.Equal(["zzzqa-phone1 (Port 1)"], Port(data, 3)["neighbors"]!.AsArray().Select(n => (string?)n));

        var address = Assert.Single(data["addresses"]!.AsArray().OfType<JsonObject>());
        Assert.Equal(("192.0.2.10", "255.255.255.0", 10), ((string?)address["address"], (string?)address["mask"], (int?)address["ifIndex"]));
        Assert.Equal(2, (int?)data["ipForwarding"]);
        var arp = Assert.Single(data["arp"]!.AsArray().OfType<JsonObject>());
        Assert.Equal(("192.0.2.20", "02:00:5E:DD:00:20", 10), ((string?)arp["ip"], (string?)arp["mac"], (int?)arp["ifIndex"]));

        var routes = data["routes"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(2, routes.Count);
        var standard = routes.Single(r => (string?)r["destination"] == "0.0.0.0");
        Assert.Equal(("0.0.0.0", "192.0.2.1", 10, "static"), ((string?)standard["mask"], (string?)standard["nextHop"], (int?)standard["ifIndex"], (string?)standard["protocol"]));
        var local = routes.Single(r => (string?)r["destination"] == "192.0.2.0");
        Assert.Equal(("255.255.255.0", "0.0.0.0", "local"), ((string?)local["mask"], (string?)local["nextHop"], (string?)local["protocol"]));

        Assert.Equal(("deliveringPower", 2), ((string?)Port(data, 1)["poe"], (int?)Port(data, 1)["poeClass"]));
        Assert.Equal("searching", (string?)Port(data, 2)["poe"]);
        Assert.Null(Port(data, 2)["poeClass"]);
        Assert.Null(Port(data, 3)["poe"]);
        var budget = Assert.Single(data["poeBudget"]!.AsArray().OfType<JsonObject>());
        Assert.Equal((1, 370, 15), ((int?)budget["group"], (int?)budget["powerW"], (int?)budget["consumptionW"]));
    }

    [Theory]
    [InlineData(false)] // genErr wie alte Agenten bei einem unbekannten Objekt
    [InlineData(true)]  // Agent schweigt zu diesem Objekt
    public async Task Failing_ip_forwarding_costs_only_this_value(bool silent)
    {
        await using var agent = Switch();
        if (silent) agent.DropOids.Add("1.3.6.1.2.1.4.1.0");
        else agent.ErrorOids.Add("1.3.6.1.2.1.4.1.0");
        var (data, _) = await Read(agent);
        Assert.Null(data["ipForwarding"]);
        // Adressen, ARP und Routen sind vorher gelesen und bleiben.
        Assert.Single(data["addresses"]!.AsArray());
        Assert.Single(data["arp"]!.AsArray());
        Assert.Equal(2, data["routes"]!.AsArray().Count);
    }

    [Fact]
    public async Task Only_get_and_getbulk_inside_the_allowed_trees_are_sent_and_secrets_stay_out()
    {
        await using var agent = Switch();
        var audit = new MemoryAuditSink();
        var (data, output) = await Read(agent, audit: audit);

        Assert.NotEmpty(agent.Requests);
        Assert.All(agent.Requests, r => Assert.Contains(r.PduType, new SnmpType?[] { SnmpType.GetRequestPdu, SnmpType.GetBulkRequestPdu }));
        Assert.All(agent.Requests.SelectMany(r => r.Oids), oid => Assert.True(SafeSnmp.IsAllowed(oid), oid));
        var serialized = JsonSerializer.Serialize(output, RunStore.Json);
        Assert.DoesNotContain(DecoyText, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(Community, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(audit.Entries, e => e.ToString().Contains(Community, StringComparison.Ordinal));
        // Gegenprobe: Die Ausgabe enthält die gelesenen Daten, und der Köder liegt wirklich im Agenten.
        Assert.Contains("zzzqa-sw1", serialized, StringComparison.Ordinal);
        Assert.Contains(audit.Entries, e => e.ToString().Contains("WALK 1.3.6.1.2.1.2.2.1.2", StringComparison.Ordinal)); // gleiche Projektion wie oben
        Assert.False(SafeSnmp.IsAllowed(DecoyUsm));
        Assert.False(SafeSnmp.IsAllowed(DecoyVendor));
        Assert.NotNull(data["ports"]);
    }

    [Fact]
    public async Task Snmp_v3_reads_the_switch_and_records_the_version()
    {
        await using var agent = Switch();
        var (data, output) = await Read(agent, V3());

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal("v3", (string?)data["version"]);
        Assert.Equal("zzzqa-sw1", (string?)data["system"]!["name"]);
        Assert.Equal(5, data["ports"]!.AsArray().Count);
        // Gegenprobe: Keine einzige Anfrage ging als v2c (Community im Klartext) hinaus.
        Assert.DoesNotContain(agent.Requests, r => r.Version != VersionCode.V3);
        Assert.Contains(agent.Requests, r => r.UserName == User && r.Answered && !r.IsDiscovery);
    }

    [Fact]
    public async Task Current_vlan_table_and_old_route_table_are_fallbacks()
    {
        await using var agent = MinimalAgent();
        agent.SetText($"{If}.2.1", "zzzqa-p1").SetInteger($"{If}.3.1", 6).SetText($"{If}.2.2", "zzzqa-p2").SetInteger($"{If}.3.2", 6)
            .SetInteger($"{BasePort}.1", 1).SetInteger($"{BasePort}.2", 2)
            // Nur die aktuelle VLAN-Tabelle (Index Zeitmarke.VLAN-ID)
            .SetBytes($"{VlanCurrent}.4.0.30", [0xC0]).SetBytes($"{VlanCurrent}.5.0.30", [0x40])
            // Nur die alte Routentabelle (RFC 1213)
            .SetInteger($"{OldRoute}.2.198.51.100.0", 1).SetIp($"{OldRoute}.7.198.51.100.0", "192.0.2.254").SetInteger($"{OldRoute}.9.198.51.100.0", 3)
            .SetIp($"{OldRoute}.11.198.51.100.0", "255.255.255.0");
        var (data, output) = await Read(agent);

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal([30], Ints(Port(data, 1)["taggedVlans"]));
        Assert.Equal([30], Ints(Port(data, 2)["untaggedVlans"]));
        Assert.Empty(Ints(Port(data, 1)["untaggedVlans"]));
        var route = Assert.Single(data["routes"]!.AsArray().OfType<JsonObject>());
        Assert.Equal(("198.51.100.0", "255.255.255.0", "192.0.2.254", 1, "static"),
            ((string?)route["destination"], (string?)route["mask"], (string?)route["nextHop"], (int?)route["ifIndex"], (string?)route["protocol"]));
        Assert.Contains(agent.Requests, r => r.Oids.Any(o => o.StartsWith(OldRoute, StringComparison.Ordinal)));

        // Gegenprobe: Mit Einträgen in der neuen Tabelle wird die alte gar nicht gefragt.
        await using var cidr = MinimalAgent();
        cidr.SetInteger($"{CidrRoute}.5.0.0.0.0.0.0.0.0.0.192.0.2.1", 1).SetInteger($"{OldRoute}.2.198.51.100.0", 1);
        var (cidrData, _) = await Read(cidr);
        Assert.Equal("0.0.0.0", (string?)Assert.Single(cidrData["routes"]!.AsArray())!["destination"]);
        Assert.DoesNotContain(cidr.Requests, r => r.Oids.Any(o => o.StartsWith(OldRoute, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Device_error_in_tables_gives_partial_result_with_system_data()
    {
        await using var agent = Switch();
        agent.BulkError = ErrorCode.GenError;
        var (data, output) = await Read(agent);

        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Ports lesen:", StringComparison.Ordinal) && w.Contains("GenError", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.StartsWith("Module lesen:", StringComparison.Ordinal));
        // Systemdaten kommen per GET und sind da.
        Assert.Equal("zzzqa-sw1", (string?)data["system"]!["name"]);
        Assert.Equal("Cisco", (string?)data["system"]!["vendor"]);
        Assert.Empty(data["ports"]!.AsArray());
    }

    [Fact]
    public async Task Silent_device_is_a_target_only_rejection_with_the_no_answer_text()
    {
        await using var agent = MinimalAgent();
        agent.Silent = true;
        var (ctx, output) = Context(V2());

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct));

        Assert.True(ex.TargetOnly);
        Assert.False(ex.AccessDenied);
        Assert.Contains(SnmpTexts.NoAnswer, ex.Message, StringComparison.Ordinal);
        Assert.Contains("ZZZ QA SNMP v2c", ex.Message, StringComparison.Ordinal);
        Assert.IsType<SnmpNoResponseException>(ex.InnerException);
        Assert.Empty(output.Data);
        // Zwei Versuche (verlorenes Paket gilt nicht als „kein SNMP“), beide unbeantwortet.
        await agent.WaitForRequestsAsync(2, Ct);
        Assert.Equal(2, agent.Requests.Count);
        Assert.All(agent.Requests, r => Assert.False(r.Answered));
    }

    [Fact]
    public async Task Non_snmp_profile_is_refused_without_a_packet()
    {
        await using var agent = MinimalAgent();
        var password = new CredentialProfile { Name = "ZZZ QA Kennwort", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Secret = CredentialProfile.ToSecure("x") };
        var (ctx, _) = Context(password);
        await Assert.ThrowsAsync<InvalidOperationException>(() => new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct));
        Assert.Empty(agent.Requests);
    }

    [Fact]
    public async Task Storage_platform_from_snmp_is_published_for_the_ssh_cli()
    {
        await using var msa = MinimalAgent().SetText(SysDescr, "HPE MSA 2060 SAS").SetOid(SysObjectId, "1.3.6.1.4.1.11.2.51");
        var shared = new RunShared();
        var (ctx, _) = Context(V2(), shared);
        await new SnmpCollector { Port = msa.Port }.CollectAsync(ctx, Ct);
        Assert.Equal(["127.0.0.1|" + StoragePlatforms.HpeMsa], shared.Published(StoragePlatforms.SnmpPublishedKey).Keys);
        Assert.Empty(shared.Published(NetPlatforms.SnmpPublishedKey));

        // Gegenprobe: ein Switch wird nicht als Speichersystem veröffentlicht.
        await using var sw = Switch();
        var shared2 = new RunShared();
        var (ctx2, _) = Context(V2(), shared2);
        await new SnmpCollector { Port = sw.Port }.CollectAsync(ctx2, Ct);
        Assert.Empty(shared2.Published(StoragePlatforms.SnmpPublishedKey));
    }

    [Fact]
    public async Task Same_bridge_mac_is_read_once_and_without_it_per_address()
    {
        await using var agent = MinimalAgent();
        var shared = new RunShared();
        var collector = new SnmpCollector { Port = agent.Port };
        var (ctx1, first) = Context(V2(), shared);
        await collector.CollectAsync(ctx1, Ct);
        var (ctx2, second) = Context(V2(), shared, address: "localhost");
        await collector.CollectAsync(ctx2, Ct);

        Assert.Equal(CollectStatus.Ok, first.Status);
        Assert.NotNull(first.Data["snmp"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        Assert.Empty(second.Data);
        Assert.Contains(second.Warnings, w => w.Contains("Bridge-MAC 02:00:5E:AA:00:01", StringComparison.Ordinal));

        // Gegenprobe: ohne Bridge-MAC (Router, Access Point) wird jede Adresse gelesen.
        await using var router = MinimalAgent(bridgeMac: false);
        var shared2 = new RunShared();
        var routerCollector = new SnmpCollector { Port = router.Port };
        var (ctx3, r1) = Context(V2(), shared2);
        await routerCollector.CollectAsync(ctx3, Ct);
        var (ctx4, r2) = Context(V2(), shared2, address: "localhost");
        await routerCollector.CollectAsync(ctx4, Ct);
        Assert.All(new[] { r1, r2 }, r => Assert.Equal(CollectStatus.Ok, r.Status));
        Assert.All(new[] { r1, r2 }, r => Assert.NotNull(r.Data["snmp"]));

        // Grenzfall: Eine Bridge-MAC aus lauter Nullen ist keine Kennung und verschmilzt keine Geräte.
        await using var zero = MinimalAgent(bridgeMac: false);
        zero.SetBytes(BridgeAddress, new byte[6]);
        var shared3 = new RunShared();
        var zeroCollector = new SnmpCollector { Port = zero.Port };
        var (ctx5, z1) = Context(V2(), shared3);
        await zeroCollector.CollectAsync(ctx5, Ct);
        var (ctx6, z2) = Context(V2(), shared3, address: "localhost");
        await zeroCollector.CollectAsync(ctx6, Ct);
        Assert.All(new[] { z1, z2 }, r => Assert.Equal(CollectStatus.Ok, r.Status));
        Assert.Null(z1.Data["snmp"]!["system"]!["bridgeMac"]);
    }

    // ---------- Hilfen des Readers ----------

    [Fact]
    public void Bridge_port_bitmap_starts_with_the_highest_bit_of_byte_zero()
    {
        Assert.Equal([1], SnmpReader.BridgePorts([0x80]));
        Assert.Equal([8], SnmpReader.BridgePorts([0x01]));
        Assert.Equal([1, 16], SnmpReader.BridgePorts([0x80, 0x01]));
        Assert.Equal([1, 3, 9], SnmpReader.BridgePorts([0xA0, 0x80]));
        Assert.Empty(SnmpReader.BridgePorts([0x00, 0x00]));
        Assert.Empty(SnmpReader.BridgePorts(null));
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.9.1.2695", "Cisco")]
    [InlineData("1.3.6.1.4.1.9", "Cisco")]
    [InlineData("1.3.6.1.4.1.30065.1.3011", "Arista")]
    [InlineData("1.3.6.1.4.1.99999.1.2", "Enterprise 99999")]
    [InlineData("1.3.6.1.2.1.1", null)]
    [InlineData("1.3.6.1.4.1.x.1", null)]
    [InlineData("1.3.6.1.4.1.-9.1", null)]
    [InlineData("1.3.6.1.4.1.", null)]
    [InlineData(null, null)]
    public void Vendor_comes_from_the_enterprise_number(string? objectId, string? vendor) => Assert.Equal(vendor, SnmpVendors.FromObjectId(objectId));

    [Fact]
    public void Mac_needs_six_bytes_not_all_zero()
    {
        Assert.Equal("02:00:5E:AA:00:01", SnmpReader.Mac(BridgeMac));
        Assert.Null(SnmpReader.Mac(new byte[6]));
        Assert.Null(SnmpReader.Mac([1, 2, 3, 4, 5]));
        Assert.Null(SnmpReader.Mac([1, 2, 3, 4, 5, 6, 7]));
        Assert.Null(SnmpReader.Mac(null));
    }

    // ---------- Zuordnung und Profile ----------

    [Theory]
    [InlineData(TargetKind.Unknown, true)]
    [InlineData(TargetKind.NetworkDevice, true)]
    [InlineData(TargetKind.Linux, true)]
    [InlineData(TargetKind.Windows, false)]
    [InlineData(TargetKind.Hypervisor, false)]
    [InlineData(TargetKind.Bmc, false)]
    public void Applies_to_targets_not_recognised_as_windows_hypervisor_or_bmc(TargetKind kind, bool expected) =>
        Assert.Equal(expected, new SnmpCollector().AppliesTo(new Target { Address = "10.0.0.1", Kind = kind }));

    [Fact]
    public void Targets_with_a_known_other_service_are_not_asked()
    {
        var collector = new SnmpCollector();
        foreach (var key in new[] { "redfish.version", VsphereFingerprints.ApiType, ProxmoxFingerprints.Server })
        {
            var target = new Target { Address = "10.0.0.1" };
            target.Fingerprints[key] = "zzzqa";
            Assert.False(collector.AppliesTo(target), key);
        }
        // Gegenprobe: ein anderes Merkmal hindert nicht.
        var other = new Target { Address = "10.0.0.1" };
        other.Fingerprints["http.server"] = "zzzqa";
        Assert.True(collector.AppliesTo(other));
    }

    [Fact]
    public void Absent_only_when_every_attempt_had_no_answer()
    {
        var c = new SnmpCollector();
        var silent = $"10.0.0.1: {SnmpTexts.NoAnswer} mit Profil „ZZZ QA“ (kein SNMP)";
        Assert.True(c.IsAbsent([silent]));
        Assert.True(c.IsAbsent([silent, silent]));
        Assert.False(c.IsAbsent([]));
        Assert.False(c.IsAbsent([silent, "10.0.0.1: Anmeldung per SNMPv3 abgelehnt (Konto auf diesem Gerät unbekannt oder Kennwort falsch)"]));
    }

    [Fact]
    public void Plan_puts_v3_before_v2c_and_gives_snmp_profiles_only_to_snmp()
    {
        var v2 = V2();
        var v3 = V3();
        var device = new Target { Address = "10.0.0.1" };
        var snmp = Assert.Single(CollectorCatalog.Plan([device], [v2, v3]), j => j.Collector.Name == "snmp");
        Assert.Equal([v3, v2], snmp.Credentials);

        // Gegenprobe: Ohne Collector-Reihenfolge bliebe die eingetragene (v2c zuerst).
        Assert.Equal([v2, v3], CollectorCatalog.Plan([device], [v2, v3], [new InOrder()]).Single().Credentials);

        // An Windows geht kein SNMP-Profil (dort das angemeldete Konto), und ohne SNMP-Profil gibt es keinen SNMP-Auftrag.
        var windows = CollectorCatalog.Plan([new Target { Address = "10.0.0.2", Kind = TargetKind.Windows }], [v2, v3]);
        Assert.DoesNotContain(windows, j => j.Collector.Name == "snmp");
        Assert.All(windows, j => Assert.DoesNotContain(j.Credentials, c => c is { Kind: CredentialKind.SnmpCommunity or CredentialKind.SnmpV3 }));
        var password = new CredentialProfile { Name = "ZZZ QA Kennwort", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\admin", Secret = CredentialProfile.ToSecure("x") };
        Assert.DoesNotContain(CollectorCatalog.Plan([device], [password]), j => j.Collector.Name == "snmp");
        Assert.Contains(CollectorCatalog.All, c => c is SnmpCollector);
    }

    /// <summary>Wie der SNMP-Collector, aber mit der Standard-Reihenfolge (für die Gegenprobe zur Planung).</summary>
    private sealed class InOrder : ICollector
    {
        public string Name => "snmp-inorder";
        public string DisplayName => "SNMP (Reihenfolge wie eingetragen)";
        public CollectorCategory Category => CollectorCategory.Network;
        public CredentialPurpose Purpose => CredentialPurpose.All;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.SnmpV3, CredentialKind.SnmpCommunity };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct) => Task.CompletedTask;
    }

    private static CredentialProfile V3Candidate(string? user, SnmpAuthProtocol auth = SnmpAuthProtocol.Sha256, SnmpPrivProtocol priv = SnmpPrivProtocol.Aes128) =>
        new() { Name = "ZZZ QA v3", Kind = CredentialKind.SnmpV3, UserName = user, SnmpAuth = auth, SnmpPriv = priv };

    [Theory]
    [InlineData(null, "SNMPv3-Benutzer fehlt.")]
    [InlineData("", "SNMPv3-Benutzer fehlt.")]
    [InlineData("zzzqa-123456789012345678901234567", "SNMPv3-Benutzer: 1 bis 32 Zeichen")] // 33 Zeichen
    [InlineData("zzzqa\tdoku", "SNMPv3-Benutzer: 1 bis 32 Zeichen")]
    [InlineData("zzzqa\ndoku", "SNMPv3-Benutzer: 1 bis 32 Zeichen")]
    [InlineData(" zzzqa", "SNMPv3-Benutzer: 1 bis 32 Zeichen")]
    [InlineData("zzzqa ", "SNMPv3-Benutzer: 1 bis 32 Zeichen")]
    [InlineData("zzzqä", "SNMPv3-Benutzer: 1 bis 32 Zeichen")]
    public void Invalid_v3_users_are_refused(string? user, string expected)
    {
        var problem = CollectorCatalog.ProfileProblem(V3Candidate(user));
        Assert.NotNull(problem);
        Assert.StartsWith(expected, problem, StringComparison.Ordinal);
        Assert.Equal(problem, SnmpProfiles.Problem(V3Candidate(user)));
    }

    [Theory]
    [InlineData("zzzqa-doku")]
    [InlineData("zzzqa doku@netz")]
    [InlineData("zzzqa-12345678901234567890123456")] // genau 32 Zeichen
    [InlineData("z")]
    public void Valid_v3_users_are_accepted(string user)
    {
        Assert.Null(CollectorCatalog.ProfileProblem(V3Candidate(user)));
        Assert.True(CollectorCatalog.IsUsable(V3Candidate(user)));
    }

    [Fact]
    public void V3_needs_auth_and_privacy()
    {
        const string expected = "SNMPv3 nur mit Authentifizierung und Verschlüsselung (authPriv).";
        Assert.Equal(expected, CollectorCatalog.ProfileProblem(V3Candidate("zzzqa", auth: SnmpAuthProtocol.None)));
        Assert.Equal(expected, CollectorCatalog.ProfileProblem(V3Candidate("zzzqa", priv: SnmpPrivProtocol.None)));
        // Gegenprobe: alte Verfahren sind erlaubt (Bestandsgeräte), eine Community braucht weder Benutzer noch Verfahren.
        Assert.Null(CollectorCatalog.ProfileProblem(V3Candidate("zzzqa", SnmpAuthProtocol.Md5, SnmpPrivProtocol.Des)));
        Assert.Null(CollectorCatalog.ProfileProblem(new CredentialProfile { Name = "ZZZ QA Community", Kind = CredentialKind.SnmpCommunity }));
    }

    [Fact]
    public void Passphrases_need_eight_characters()
    {
        Assert.False(SnmpProfiles.IsValidPassphrase(CredentialProfile.ToSecure("zzzqa-7")));
        Assert.True(SnmpProfiles.IsValidPassphrase(CredentialProfile.ToSecure("zzzqa-88")));
        Assert.False(SnmpProfiles.IsValidPassphrase(CredentialProfile.ToSecure("")));
        Assert.Equal(8, SnmpProfiles.MinPassphraseLength);
    }

    // ---------- Dokument ----------

    private static Section SnmpDoc(params CollectorOutput[] outputs) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, DateTimeOffset.Now).Sections.Single(s => s.Title == "Netzwerkgeräte (SNMP)");

    private static TableBlock Table(Section device, string title) =>
        device.Subsections.Single(s => s.Title == title).Blocks.OfType<TableBlock>().Single();

    private static IReadOnlyList<string> Row(TableBlock table, string first) => table.Rows.Single(r => r[0] == first);

    private static string? Value(Section device, string key) =>
        device.Blocks.OfType<TableBlock>().First(t => t.IsKeyValue).Rows.SingleOrDefault(r => r[0] == key)?[1];

    [Fact]
    public async Task Document_shows_the_switch_with_ports_vlans_and_neighbors()
    {
        await using var agent = Switch();
        var (_, output) = await Read(agent);

        var section = SnmpDoc(output);
        var texts = WindowsDetailsTests.Texts(section).ToList();
        Assert.Contains("1 Netzwerkgerät über SNMP gelesen.", texts);
        var device = Assert.Single(section.Subsections, s => s.Title == "zzzqa-sw1");
        Assert.Equal("Cisco", Value(device, "Hersteller"));
        Assert.Equal("zzzqa-C9300", Value(device, "Modell"));
        Assert.Equal("ZZZQA0001", Value(device, "Seriennummer"));
        Assert.Equal("17.9.4", Value(device, "Software"));
        Assert.Equal("1 Tage (Zähler läuft nach 497 Tagen über)", Value(device, "Laufzeit"));
        Assert.Equal("15 W von 370 W", Value(device, "PoE-Leistung"));
        Assert.Equal("127.0.0.1 (SNMPv2c)", Value(device, "Gelesen über"));

        Assert.Contains("4 Ports, davon 2 mit Link.", WindowsDetailsTests.Texts(device.Subsections.Single(s => s.Title == "Ports")));
        var ports = Table(device, "Ports");
        Assert.Equal(["Gi1/0/1", "zzzqa Uplink", "Link", "1 Gbit/s", "U 10, T 20–22", "", "an (Klasse 2)", "2", "zzzqa-core1 (zzzqa-ge-0/0/1)"], Row(ports, "Gi1/0/1"));
        Assert.Equal(["Te1/0/2", "", "Link", "10 Gbit/s", "T 20–22, PVID 1", "Po1", "bereit", "1", "zzzqa-ap-chassis (zzzqa-eth0)"], Row(ports, "Te1/0/2"));
        // Deaktivierter Port: keine Geschwindigkeit, PVID gleich dem untagged VLAN wird nicht extra genannt.
        Assert.Equal(["zzzqa GigabitEthernet1/0/3", "", "deaktiviert", "", "U 10", "", "", "", "zzzqa-phone1 (Port 1)"], Row(ports, "zzzqa GigabitEthernet1/0/3"));
        Assert.Equal("Aggregation", Row(ports, "Po1")[5]);
        Assert.DoesNotContain(ports.Rows, r => r[0] == "Vl10"); // VLAN-Schnittstelle gehört nicht zu den Ports
        Assert.Equal(["Vl10", "", "Link", "192.0.2.10/255.255.255.0"], Row(Table(device, "Weitere Schnittstellen"), "Vl10"));

        var vlans = Table(device, "VLANs");
        Assert.Equal(["10", "zzzqa-daten", "2", "0"], Row(vlans, "10"));
        Assert.Equal(["20", "zzzqa-vlan20", "0", "2"], Row(vlans, "20"));

        var neighbors = Table(device, "Nachbarn (LLDP/CDP)");
        Assert.Equal(["Gi1/0/1", "LLDP", "zzzqa-core1", "zzzqa-ge-0/0/1", "192.0.2.1", "zzzqa Core OS"], Row(neighbors, "Gi1/0/1"));
        Assert.Equal(["zzzqa GigabitEthernet1/0/3", "CDP", "zzzqa-phone1", "Port 1", "192.0.2.50", "zzzqa IP Phone"], Row(neighbors, "zzzqa GigabitEthernet1/0/3"));
        Assert.Equal(["192.0.2.10", "255.255.255.0", "Vl10"], Row(Table(device, "IP-Adressen"), "192.0.2.10"));
        Assert.Equal(["0.0.0.0", "0.0.0.0", "192.0.2.1", "Vl10", "statisch"], Row(Table(device, "Routen"), "0.0.0.0"));
        Assert.Contains(texts, t => t.StartsWith("MAC-Tabelle: 3 Einträge, ARP-Tabelle: 1 Einträge", StringComparison.Ordinal));

        // v2c ist unverschlüsselt: offen genannt. Kein Hinweis zur Abfrage bei vollständigem Lesen.
        Assert.Contains(section.Blocks.OfType<ParagraphBlock>(), p => p.IsNote && p.Text.StartsWith("Über SNMPv2c gelesen", StringComparison.Ordinal)
                                                                    && p.Text.Contains("zzzqa-sw1", StringComparison.Ordinal));
        Assert.DoesNotContain(section.Subsections, s => s.Title == "Hinweise zur Abfrage");
        Assert.DoesNotContain(texts, t => t.Contains(Community, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_has_no_v2c_note_for_v3_devices()
    {
        await using var agent = MinimalAgent();
        var (_, output) = await Read(agent, V3());
        var section = SnmpDoc(output);
        Assert.DoesNotContain(section.Blocks.OfType<ParagraphBlock>(), p => p.Text.Contains("SNMPv2c", StringComparison.Ordinal));
        Assert.Equal("127.0.0.1 (SNMPv3)", Value(section.Subsections.Single(s => s.Title == "zzzqa-sw1"), "Gelesen über"));
    }

    private static CollectorOutput Silent(string address) => new()
    {
        Collector = "snmp", Target = address, Category = CollectorCategory.Network, Status = CollectStatus.Skipped,
        Errors = { $"{address}: {SnmpTexts.NoAnswer} mit Profil „ZZZ QA SNMP v2c“ (kein SNMP, Port gefiltert oder Community falsch)" },
    };

    [Fact]
    public void Silent_targets_form_one_paragraph_and_other_errors_are_query_hints()
    {
        var failed = new CollectorOutput
        {
            Collector = "snmp", Target = "10.0.0.9", Category = CollectorCategory.Network, Status = CollectStatus.Failed,
            Errors = { "10.0.0.9: Anmeldung per SNMPv3 abgelehnt (Konto auf diesem Gerät unbekannt oder Kennwort falsch)" },
        };
        var section = SnmpDoc(Silent("10.0.0.7"), Silent("10.0.0.5"), failed);
        var texts = WindowsDetailsTests.Texts(section).ToList();

        Assert.Contains("Kein Netzwerkgerät konnte über SNMP gelesen werden.", texts);
        Assert.Contains("Ohne SNMP-Antwort (kein SNMP, Port 161 gefiltert oder Zugang falsch): 10.0.0.5, 10.0.0.7.", texts);
        var hints = Assert.Single(section.Subsections, s => s.Title == "Hinweise zur Abfrage");
        var row = Assert.Single(((TableBlock)hints.Blocks.Single()).Rows);
        Assert.Equal("10.0.0.9", row[0]);
        Assert.Contains("abgelehnt", row[1], StringComparison.Ordinal);
        Assert.DoesNotContain(texts, t => t.Contains("10.0.0.9", StringComparison.Ordinal) && t.StartsWith("Ohne SNMP-Antwort", StringComparison.Ordinal));

        // Grenzfall: Skipped, aber ein anderer Fehler dabei – kein „stilles“ Ziel.
        var mixed = Silent("10.0.0.8");
        mixed.Errors.Add("10.0.0.8: zzzqa anderer Fehler");
        var mixedSection = SnmpDoc(mixed);
        Assert.DoesNotContain(WindowsDetailsTests.Texts(mixedSection), t => t.StartsWith("Ohne SNMP-Antwort", StringComparison.Ordinal));
        Assert.Single(mixedSection.Subsections, s => s.Title == "Hinweise zur Abfrage");
    }

    [Fact]
    public void Many_silent_targets_are_cut_off_with_a_count()
    {
        var outputs = Enumerable.Range(1, DocumentBuilder.MaxNoAnswerShown + 3).Select(i => Silent($"10.0.{i / 250}.{i % 250 + 1}")).ToArray();
        var paragraph = Assert.Single(WindowsDetailsTests.Texts(SnmpDoc(outputs)), t => t.StartsWith("Ohne SNMP-Antwort", StringComparison.Ordinal));
        Assert.EndsWith(" und 3 weitere.", paragraph, StringComparison.Ordinal);

        // Gegenprobe: genau an der Grenze ohne Zusatz.
        var exact = Enumerable.Range(1, DocumentBuilder.MaxNoAnswerShown).Select(i => Silent($"10.0.{i / 250}.{i % 250 + 1}")).ToArray();
        var exactParagraph = Assert.Single(WindowsDetailsTests.Texts(SnmpDoc(exact)), t => t.StartsWith("Ohne SNMP-Antwort", StringComparison.Ordinal));
        Assert.DoesNotContain("weitere", exactParagraph, StringComparison.Ordinal);
    }

    [Fact]
    public void No_snmp_chapter_without_snmp_outputs() =>
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Kunde", [new CollectorOutput { Collector = "windows", Target = "10.0.0.1" }], DateTimeOffset.Now).Sections,
            s => s.Title == "Netzwerkgeräte (SNMP)");

    [Theory]
    [InlineData(new[] { 1, 2, 3, 5 }, "1–3, 5")]
    [InlineData(new[] { 20, 21, 22 }, "20–22")]
    [InlineData(new[] { 1, 3 }, "1, 3")]
    [InlineData(new[] { 7 }, "7")]
    [InlineData(new[] { 1, 2, 4, 5, 6, 9 }, "1–2, 4–6, 9")]
    [InlineData(new int[0], "")]
    public void Ranges_join_consecutive_numbers(int[] numbers, string expected) => Assert.Equal(expected, DocumentBuilder.Ranges(numbers));
}
