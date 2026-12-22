using System.Text.Json.Nodes;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.Wlan;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports.Snmp;
using static ItDoku.Collectors.Wlan.AireOsReader;

namespace ItDoku.Tests;

/// <summary>
/// Cisco AireOS controller via SNMP against the <see cref="SnmpTestAgent"/> with an invented 5520. Every column with a
/// key or password (and in the client table) contains a decoy (ZZZCANARY…): the tests show that none is
/// requested, delivered by the agent or taken into the model.
/// </summary>
public sealed class AireOsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SysDescr = "1.3.6.1.2.1.1.1.0";
    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string SysName = "1.3.6.1.2.1.1.5.0";
    private const string Canary = "ZZZCANARY";

    private const string Ap1 = "2.0.0.0.16.1"; // Base MAC 02:00:00:00:10:01
    private const string Ap2 = "2.0.0.0.16.2";

    /// <summary>Text index as in the device: length, then the characters.</summary>
    private static string Index(string text) => $"{text.Length}." + string.Join('.', text.Select(c => ((int)c).ToString(System.Globalization.CultureInfo.InvariantCulture)));

    /// <summary>Columns with secrets and clients, each filled with a decoy.</summary>
    private static readonly string[] SecretCells =
    [
        "1.3.6.1.4.1.14179.2.1.1.1.10.4", "1.3.6.1.4.1.14179.2.1.1.1.22.2", "1.3.6.1.4.1.14179.2.1.1.1.46.2", "1.3.6.1.4.1.14179.2.1.1.1.50.2",
        "1.3.6.1.4.1.14179.2.1.1.1.57.2", "1.3.6.1.4.1.14179.2.1.1.1.58.2", "1.3.6.1.4.1.9.9.521.1.1.1.1.8.2", "1.3.6.1.4.1.9.9.521.1.1.5.1.4.2.1",
        "1.3.6.1.4.1.14179.2.5.1.1.4.1", "1.3.6.1.4.1.14179.2.5.1.1.18.1", "1.3.6.1.4.1.14179.2.5.2.1.4.1",
        "1.3.6.1.4.1.14179.2.5.11.1.2." + "11.122.122.122.113.97.45.97.100.109.105.110", "1.3.6.1.4.1.14179.1.2.5.5.1.1.4.122.122.122.113",
        "1.3.6.1.4.1.14179.2.1.4.1.3.2.0.0.0.0.153",
    ];

    internal static SnmpTestAgent Controller(bool securityTable = true)
    {
        var a = SnmpCollectorTests.MinimalAgent(bridgeMac: false)
            .SetText(SysName, "zzzqa-wlc5520").SetText(SysDescr, "Cisco Controller").SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2170");
        // As in the device, every row of the AP and radio tables is populated in all columns of the MIB. Both tables are read
        // without single steps; the GETBULK overshoot (at most 19 objects) thus stays in the neighboring columns of the same
        // table. (The rows below set the read columns themselves, with gaps for the fallbacks.)
        int[] apColumns = [1, 2, 9, 10, 11, 12, 13, 18, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 31, 32];
        int[] radioColumns = [1, 3, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 28];
        foreach (var c in apColumns)
            foreach (var ap in new[] { Ap1, Ap2 })
                a.SetInteger($"{Ap}.{c}.{ap}", 0);
        foreach (var c in radioColumns)
            foreach (var r in new[] { $"{Ap1}.0", $"{Ap1}.1", $"{Ap2}.0", $"{Ap2}.1", $"{Ap2}.2" })
                a.SetInteger($"{AireOsReader.Radio}.{c}.{r}", 0);
        a.SetText(MachineModel, "AIR-CT5520-K9").SetText(SerialNumber, "ZZZQA5520SN").SetText(ProductVersion, "8.10.190.0");

        // APs: one normal, one FlexConnect, downloading software, shut down, without an Ethernet MAC.
        a.SetText($"{ApName}.{Ap1}", "zzzqa-ap-a").SetInteger($"{ApMode}.{Ap1}", 0)
            .SetInteger($"{ApStatus}.{Ap1}", 1).SetText($"{ApSoftware}.{Ap1}", "8.10.190.0").SetText($"{ApModel}.{Ap1}", "AIR-AP2802I-E-K9")
            .SetText($"{ApSerial}.{Ap1}", "ZZZQAAP1").SetIp($"{ApIp}.{Ap1}", "192.0.2.41").SetText($"{ApGroup}.{Ap1}", "ZZZQA-Group-1")
            .SetBytes($"{ApEthernetMac}.{Ap1}", [0x02, 0, 0, 0, 0, 0x4a]).SetInteger($"{ApAdmin}.{Ap1}", 1);
        a.SetText($"{ApName}.{Ap2}", "zzzqa-ap-b").SetInteger($"{ApMode}.{Ap2}", 2).SetInteger($"{ApStatus}.{Ap2}", 3)
            .SetText($"{ApModel}.{Ap2}", "AIR-AP1852I-E-K9").SetIp($"{ApIp}.{Ap2}", "192.0.2.42").SetText($"{ApGroup}.{Ap2}", "zzzqa-group-0")
            .SetInteger($"{ApAdmin}.{Ap2}", 2);
        // Radios: 5 GHz on slot 0, still ordered by band in the document (2.4 GHz first).
        Radio(a, Ap1, 0, type: 2, channel: 36, oper: 2, admin: 1, width: 5);
        Radio(a, Ap1, 1, type: 1, channel: 6, oper: 2, admin: 1, width: 3);
        Radio(a, Ap2, 0, type: 1, channel: 11, oper: 1, admin: 2, width: null);
        Radio(a, Ap2, 1, type: 6, channel: 37, oper: 1, admin: 1, width: 3);
        Radio(a, Ap2, 2, type: 7, channel: 100, oper: 2, admin: 1, width: 4);

        Wlan(a, 1, "ZZZQA Office", "ZZZQA-Corp", admin: 1, rsn: 1, iface: "zzzqa-office", wpa1: 2, wpa2: 1, wpa3: 2, akm: [0x80, 0x00], security: securityTable);
        Wlan(a, 2, "ZZZQA Depot", "ZZZQA-Psk", admin: 1, rsn: 1, iface: "management", wpa1: 1, wpa2: 1, wpa3: 2, akm: [0x20, 0x00], security: securityTable);
        Wlan(a, 3, "ZZZQA Guest", "ZZZQA-Guest", admin: 1, rsn: 0, web: 1, broadcast: 0, iface: "zzzqa-guest", security: securityTable);
        Wlan(a, 4, "ZZZQA Old", "ZZZQA-Wep", admin: 0, rsn: 0, staticWep: 1, security: securityTable);
        Wlan(a, 5, "ZZZQA New", "ZZZQA-Sae", admin: 1, rsn: 1, wpa1: 2, wpa2: 2, wpa3: 1, akm: [0x00, 0x80], security: securityTable);
        Wlan(a, 6, "ZZZQA Owe", "ZZZQA-Owe", admin: 1, rsn: 1, wpa1: 2, wpa2: 1, wpa3: 2, akm: [0x00, 0x40], security: securityTable);
        // Without a row in the security table (e.g. older version): text only.
        Wlan(a, 7, "ZZZQA Rest", "ZZZQA-Rest", admin: 1, rsn: 1, rsnPsk: 1, security: false);

        a.SetInteger($"{InterfaceVlan}.{Index("zzzqa-office")}", 10).SetInteger($"{InterfaceVlan}.{Index("management")}", 0)
            .SetInteger($"{InterfaceVlan}.{Index("zzzqa-guest")}", 30);
        a.SetIp($"{RadiusAuthAddress}.1", "192.0.2.10").SetInteger($"{RadiusAuthPort}.1", 1812).SetInteger($"{RadiusAuthStatus}.1", 1)
            .SetIp($"{RadiusAuthAddress}.2", "192.0.2.11").SetInteger($"{RadiusAuthPort}.2", 1812).SetInteger($"{RadiusAuthStatus}.2", 0)
            .SetIp($"{RadiusAcctAddress}.1", "192.0.2.10").SetInteger($"{RadiusAcctPort}.1", 1813).SetInteger($"{RadiusAcctStatus}.1", 1)
            .SetIp($"{RadiusAcctAddress}.17", "192.0.2.12").SetInteger($"{RadiusAcctPort}.17", 1813).SetInteger($"{RadiusAcctStatus}.17", 1);
        a.SetInteger($"{UserAccess}.{Index("zzzqa-admin")}", 2).SetInteger($"{UserAccess}.{Index("zzzqa-ro")}", 1);

        for (var k = 0; k < SecretCells.Length; k++) a.SetText(SecretCells[k], $"{Canary}{k:00}");
        return a;
    }

    private static void Radio(SnmpTestAgent a, string ap, int slot, int type, int channel, int oper, int admin, int? width)
    {
        var i = $"{ap}.{slot}";
        a.SetInteger($"{RadioType}.{i}", type).SetInteger($"{RadioChannel}.{i}", channel).SetInteger($"{RadioOper}.{i}", oper).SetInteger($"{RadioAdmin}.{i}", admin);
        if (width is { } w) a.SetInteger($"{RadioWidth}.{i}", w);
    }

    private static void Wlan(SnmpTestAgent a, int index, string ssid, string profile, int admin, int rsn, string? iface = null, int web = 0,
        int broadcast = 1, int staticWep = 0, int rsnPsk = 0, int? wpa1 = null, int? wpa2 = null, int? wpa3 = null, byte[]? akm = null, bool security = true)
    {
        a.SetText($"{EssSsid}.{index}", ssid).SetInteger($"{EssAdmin}.{index}", admin).SetInteger($"{EssStaticWep}.{index}", staticWep)
            .SetInteger($"{Ess8021x}.{index}", 0).SetInteger($"{Ess8021xEncryption}.{index}", 4).SetInteger($"{EssWpa}.{index}", 0)
            .SetInteger($"{EssWeb}.{index}", web).SetInteger($"{EssWpaPsk}.{index}", 0).SetInteger($"{EssBroadcast}.{index}", broadcast)
            .SetInteger($"{EssRsn}.{index}", rsn).SetInteger($"{EssRsnPsk}.{index}", rsnPsk).SetText($"{WlanProfile}.{index}", profile);
        if (iface is not null) a.SetText($"{EssInterface}.{index}", iface);
        if (!security) return;
        a.SetInteger($"{SecWpaSupport}.{index}", rsn == 1 ? 1 : 2);
        if (wpa2 is null) return;
        a.SetInteger($"{SecWpa1}.{index}", wpa1!.Value).SetInteger($"{SecWpa2}.{index}", wpa2.Value).SetInteger($"{SecWpa3}.{index}", wpa3!.Value)
            .SetBytes($"{SecAkm}.{index}", akm!);
    }

    private static async Task<CollectorOutput> Read(SnmpTestAgent agent)
    {
        var (ctx, output) = SnmpCollectorTests.Context(SnmpCollectorTests.V2());
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return output;
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    private static string J(JsonNode? node) => node is null ? "" : string.Join(",", node.AsArray().Select(x => x!.ToString()));

    [Fact]
    public async Task Reads_aps_radios_wlans_and_servers_into_the_common_model()
    {
        await using var agent = Controller();
        var output = await Read(agent);
        var d = output.Data["wlan"]!;
        Assert.Equal(("cisco-aireos", "Cisco", "AireOS (SNMP)"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal(("Cisco AireOS controller (AIR-CT5520-K9)", "8.10.190.0", "zzzqa-wlc5520"),
            (Str(d["system"], "controller"), Str(d["system"], "version"), Str(d["system"], "hostname")));
        var wlc = Named(d, "devices", "zzzqa-wlc5520");
        Assert.Equal(("Controller", "AIR-CT5520-K9", "ZZZQA5520SN"), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial")));

        var a = Named(d, "devices", "zzzqa-ap-a");
        Assert.Equal(("Access Point", "ZZZQA-Group-1", "AIR-AP2802I-E-K9", "ZZZQAAP1", "192.0.2.41", "02:00:00:00:00:4a", "connected", "true"),
            (Str(a, "type"), Str(a, "site"), Str(a, "model"), Str(a, "serial"), Str(a, "ip"), Str(a, "mac"), Str(a, "state"), Str(a, "connected")));
        Assert.Equal("2.4 GHz channel 6 (20 MHz); 5 GHz channel 36 (80 MHz)", Str(a, "radios"));
        var b = Named(d, "devices", "zzzqa-ap-b");
        // Without an Ethernet MAC, the base MAC from the index.
        Assert.Equal(("Access Point (FlexConnect)", "downloading software, turned off", "true", "02:00:00:00:10:02",
            "2.4 GHz channel 11 off; 5/6 GHz (XOR) channel 100 (40 MHz); 6 GHz channel 37 (20 MHz) out of service"),
            (Str(b, "type"), Str(b, "state"), Str(b, "connected"), Str(b, "mac"), Str(b, "radios")));
        Assert.Equal("zzzqa-group-0,ZZZQA-Group-1", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        var corp = Named(d, "ssids", "ZZZQA Office");
        Assert.Equal(("WPA2 802.1X", "enterprise", "true", "10", "zzzqa-office"),
            (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "enabled"), Str(corp, "vlan"), Str(corp, "network")));
        var psk = Named(d, "ssids", "ZZZQA Depot");
        Assert.Equal(("WPA + WPA2 PSK", "personal", "true", "0"), (Str(psk, "security"), Str(psk, "securityClass"), Str(psk, "legacyWpa"), Str(psk, "vlan")));
        var guest = Named(d, "ssids", "ZZZQA Guest");
        Assert.Equal(("open with web logon", "open", "true", "30"), (Str(guest, "security"), Str(guest, "securityClass"), Str(guest, "hidden"), Str(guest, "vlan")));
        var old = Named(d, "ssids", "ZZZQA Old");
        Assert.Equal(("WEP", "wep", "false"), (Str(old, "security"), Str(old, "securityClass"), Str(old, "enabled")));
        Assert.Equal(("WPA3 SAE", "personal", "false"), (Str(Named(d, "ssids", "ZZZQA New"), "security"), Str(Named(d, "ssids", "ZZZQA New"), "securityClass"),
            Str(Named(d, "ssids", "ZZZQA New"), "legacyWpa")));
        Assert.Equal("OWE (Enhanced Open)", Str(Named(d, "ssids", "ZZZQA Owe"), "security"));
        var rest = Named(d, "ssids", "ZZZQA Rest");
        Assert.Equal(("WPA/WPA2 PSK (version not readable)", "personal", null), (Str(rest, "security"), Str(rest, "securityClass"), Str(rest, "legacyWpa")));
        Assert.Equal(7, d["ssids"]!.AsArray().Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("WPA versions and key management not readable", StringComparison.Ordinal));
        Assert.StartsWith("WPA versions", J(d["warnings"]), StringComparison.Ordinal);

        Assert.Equal(("10", "Interface"), (Str(Named(d, "networks", "zzzqa-office"), "vlan"), Str(Named(d, "networks", "zzzqa-office"), "purpose")));
        // RADIUS: the disabled server is missing; authentication and accounting in one row.
        var radius = Assert.Single(d["radius"]!.AsArray())!;
        // Row 17 is the last according to the MIB.
        Assert.Equal(("RADIUS", "192.0.2.10:1812", "192.0.2.10:1813,192.0.2.12:1813"), (Str(radius, "name"), J(radius["servers"]), J(radius["accounting"])));
        Assert.Equal(("read and write", "read access only"), (Str(Named(d, "admins", "zzzqa-admin"), "role"), Str(Named(d, "admins", "zzzqa-ro"), "role")));
        Assert.All(d["admins"]!.AsArray(), x => Assert.Equal(["name", "role"], x!.AsObject().Select(p => p.Key).Order()));

        var findings = J(d["findings"]);
        Assert.Contains("SSID \"ZZZQA Guest\" is open", findings, StringComparison.Ordinal);
        Assert.Contains("SSID \"ZZZQA Depot\" allows WPA (version 1)", findings, StringComparison.Ordinal);
        // The SNMP part stays as before.
        Assert.NotNull(output.Data["snmp"]);
    }

    [Fact]
    public async Task No_secret_is_requested_served_or_taken_over()
    {
        await using var agent = Controller();
        var output = await Read(agent);
        Assert.NotNull(output.Data["wlan"]);
        var text = output.Data.ToJsonString() + string.Join("\n", output.Warnings.Concat(output.Errors));
        Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        // Neither requested nor delivered (as an object past the end of a GETBULK).
        Assert.DoesNotContain(agent.Requests.SelectMany(r => r.Oids), o => SecretCells.Any(s => o == s));
        Assert.Empty(agent.Served.Intersect(SecretCells));
        // Counter-check: the decoys are in the agent, and the neighboring columns were really delivered.
        Assert.Contains($"{EssSsid}.4", agent.Served);
        Assert.Contains($"{RadiusAuthAddress}.1", agent.Served);
        // Counter-check to the overshoot: the AP and radio tables are read in rounds of 20 rows, so the agent delivers
        // neighboring columns too.
        Assert.Contains($"{AireOsReader.Radio}.3.{Ap1}.0", agent.Served);
        Assert.Contains($"{Ap}.9.{Ap1}", agent.Served);
    }

    [Fact]
    public async Task A_small_controller_gets_no_key_column_by_getbulk_overrun()
    {
        // One WLAN and one account: without single steps the GETBULK overshoot (19 objects) would reach past the SSID column
        // to the key columns of the same row (WEP .10, VPN .22) and past the account to the following AAA tables (.19, .22).
        await using var agent = SnmpCollectorTests.MinimalAgent(bridgeMac: false).SetText(SysName, "zzzqa-wlc").SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2427");
        int[] keys = [10, 22, 46, 50, 57, 58];
        for (var c = 3; c <= 60; c++)
            if (!keys.Contains(c)) agent.SetInteger($"{Ess}.{c}.2", 0);
        foreach (var c in keys) agent.SetText($"{Ess}.{c}.2", $"{Canary}-ess-{c}");
        agent.SetText($"{EssSsid}.2", "ZZZQA Small").SetInteger($"{EssAdmin}.2", 1).SetInteger($"{EssRsn}.2", 1).SetInteger($"{EssRsnPsk}.2", 1);
        var user = Index("zzzqa-admin");
        agent.SetText($"1.3.6.1.4.1.14179.2.5.11.1.2.{user}", $"{Canary}-pw").SetInteger($"{UserAccess}.{user}", 2)
            .SetInteger($"1.3.6.1.4.1.14179.2.5.11.1.23.{user}", 1)
            .SetText("1.3.6.1.4.1.14179.2.5.19.1.3.1", $"{Canary}-policy").SetText("1.3.6.1.4.1.14179.2.5.22.1.2.1", $"{Canary}-apauth");
        // Neighbors as in the device: after the (here empty) AP tables the scalars of bsnGlobalDot11Config, after the accounts
        // the switch bsnRadiusAuthKeyWrapEnable.
        agent.SetInteger("1.3.6.1.4.1.14179.2.3.1.1.0", 1).SetInteger("1.3.6.1.4.1.14179.2.5.12.0", 2);
        var output = await Read(agent);
        var d = output.Data["wlan"]!;
        Assert.Equal("ZZZQA Small", Str(Assert.Single(d["ssids"]!.AsArray()), "name"));
        Assert.Equal("zzzqa-admin", Str(Assert.Single(d["admins"]!.AsArray()), "name"));
        string[] canaries = [.. keys.Select(c => $"{Ess}.{c}.2"), $"1.3.6.1.4.1.14179.2.5.11.1.2.{user}", "1.3.6.1.4.1.14179.2.5.19.1.3.1", "1.3.6.1.4.1.14179.2.5.22.1.2.1"];
        Assert.Empty(agent.Served.Intersect(canaries));
        // The RADIUS tables (empty here) are not walked: the table with the passwords follows them.
        Assert.DoesNotContain(agent.Requests.SelectMany(r => r.Oids), o => o is RadiusAuthAddress or RadiusAcctAddress);
        Assert.Contains($"{RadiusAcctAddress}.17", agent.Requests.SelectMany(r => r.Oids));
        Assert.DoesNotContain(Canary, output.Data.ToJsonString(), StringComparison.Ordinal);
        // Counter-check: exactly one object was delivered after the SSID (single step), it is in the neighboring column.
        Assert.Contains($"{Ess}.3.2", agent.Served);
        Assert.DoesNotContain($"{Ess}.4.2", agent.Served);
    }

    [Fact]
    public async Task Missing_values_never_make_a_wlan_open()
    {
        // 1: the deprecated bsn switches are missing (newer version), the security table is there: stays WPA2.
        // 3: the block with the bsn columns of the first rows fails (error status): security not readable, not "open".
        // 7: without security table and without bsn switches: not readable instead of open.
        await using var agent = Controller().Remove($"{EssWpa}.1").Remove($"{EssRsn}.1").Remove($"{EssWpa}.7").Remove($"{EssRsn}.7");
        agent.ErrorOids.Add($"{EssAdmin}.3");
        Assert.Equal("not readable", Str(Named((await Read(agent)).Data["wlan"]!, "ssids", "ZZZQA Rest"), "security"));
        var output = await Read(agent);
        var d = output.Data["wlan"]!;
        Assert.Equal(("WPA2 802.1X", "enterprise"), (Str(Named(d, "ssids", "ZZZQA Office"), "security"), Str(Named(d, "ssids", "ZZZQA Office"), "securityClass")));
        var guest = Named(d, "ssids", "ZZZQA Guest");
        Assert.Equal(("not readable", null), (Str(guest, "security"), Str(guest, "securityClass")));
        Assert.DoesNotContain("ZZZQA Guest\" is open", J(d["findings"]), StringComparison.Ordinal);
        Assert.Contains(output.Warnings, w => w.StartsWith("Security of ", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("query/queries answered with an error by the controller", StringComparison.Ordinal));
        // Counter-check: rows in other blocks are still evaluated, a really open WLAN stays open.
        Assert.Equal("WEP", Str(Named(d, "ssids", "ZZZQA Old"), "security"));
        await using var plain = Controller();
        Assert.Contains("ZZZQA Guest\" is open", J((await Read(plain)).Data["wlan"]!["findings"]), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_error_in_the_lwapp_columns_keeps_the_airespace_columns()
    {
        // An agent without CISCO-LWAPP-WLAN-SECURITY-MIB that answers with an error status: only these columns are missing.
        await using var agent = Controller();
        agent.ErrorOids.Add($"{SecWpa2}.1");
        var output = await Read(agent);
        var office = Named(output.Data["wlan"]!, "ssids", "ZZZQA Office");
        Assert.Equal(("WPA/WPA2 802.1X (version not readable)", "enterprise", "true"),
            (Str(office, "security"), Str(office, "securityClass"), Str(office, "enabled")));
    }

    [Fact]
    public async Task Dynamic_wep_and_8021x_without_encryption()
    {
        await using var agent = Controller();
        agent.SetInteger($"{Ess8021x}.3", 1).SetInteger($"{Ess8021xEncryption}.3", 0).SetInteger($"{EssWeb}.3", 0);
        agent.SetInteger($"{Ess8021x}.6", 1).SetInteger($"{Ess8021xEncryption}.6", 4).SetInteger($"{EssRsn}.6", 0).SetInteger($"{SecWpaSupport}.6", 2);
        var d = (await Read(agent)).Data["wlan"]!;
        Assert.Equal(("WEP", "wep"), (Str(Named(d, "ssids", "ZZZQA Guest"), "security"), Str(Named(d, "ssids", "ZZZQA Guest"), "securityClass")));
        var none = Named(d, "ssids", "ZZZQA Owe");
        Assert.Equal(("802.1X without encryption", null), (Str(none, "security"), Str(none, "securityClass")));
        Assert.DoesNotContain("ZZZQA Owe\" is open", J(d["findings"]), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stale_values_are_not_taken_over()
    {
        await using var agent = Controller();
        // Key management without WPA enabled (leftover of an earlier setting) does not count.
        agent.SetBytes($"{SecAkm}.3", [0x20, 0x40]); // PSK and OWE
        // RADIUS server without a port; an interface name outside ASCII.
        // Without an accounting server an empty RADIUS group would otherwise remain.
        agent.Remove($"{RadiusAuthPort}.1").Remove($"{RadiusAcctAddress}.1").Remove($"{RadiusAcctAddress}.17").SetInteger($"{InterfaceVlan}.3.200.201.202", 5);
        var output = await Read(agent);
        var d = output.Data["wlan"]!;
        Assert.Equal(("open with web logon", "open"), (Str(Named(d, "ssids", "ZZZQA Guest"), "security"), Str(Named(d, "ssids", "ZZZQA Guest"), "securityClass")));
        Assert.Empty(d["radius"]?.AsArray() ?? []);
        Assert.Contains("1 interface or account names not readable as text, they are missing.", output.Warnings);
        Assert.Equal(3, d["networks"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_table_answered_with_an_error_costs_only_that_table()
    {
        await using var agent = Controller();
        agent.ErrorOids.Add(InterfaceVlan);
        var output = await Read(agent);
        var d = output.Data["wlan"]!;
        Assert.Contains("Interfaces: answered with an error by the controller, the details are missing.", output.Warnings);
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Office"), "vlan"));
        Assert.Equal(7, d["ssids"]!.AsArray().Count);
    }

    [Fact]
    public async Task An_embedded_controller_without_airespace_tables_gets_no_wlan_model()
    {
        // Mobility Express identifier of a Catalyst 9100 running the Embedded Wireless Controller (IOS-XE).
        await using var agent = SnmpCollectorTests.MinimalAgent(bridgeMac: false).SetText(SysName, "zzzqa-ewc").SetOid(SysObjectId, "1.3.6.1.4.1.9.1.2840");
        var output = await Read(agent);
        Assert.Null(output.Data["wlan"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("Identifier of a Cisco AireOS controller, but no AIRESPACE data", StringComparison.Ordinal));
        Assert.NotNull(output.Data["snmp"]);
        // Counter-check: with one WLAN the model is created.
        agent.SetText($"{EssSsid}.1", "ZZZQA Ewc");
        Assert.NotNull((await Read(agent)).Data["wlan"]);
    }

    [Fact]
    public async Task Only_aireos_controllers_get_a_wlan_model()
    {
        // Counter-check: a switch and a Catalyst 9800 with the same tables are not read as AireOS.
        foreach (var objectId in new[] { "1.3.6.1.4.1.9.1.2695", "1.3.6.1.4.1.9.1.2530" })
        {
            await using var agent = Controller().SetOid(SysObjectId, objectId);
            var output = await Read(agent);
            Assert.Null(output.Data["wlan"]);
            Assert.DoesNotContain(agent.Requests.SelectMany(r => r.Oids), o => o.StartsWith("1.3.6.1.4.1.14179", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Without_the_security_table_wpa_wlans_are_text_only()
    {
        await using var agent = Controller(securityTable: false);
        var d = (await Read(agent)).Data["wlan"]!;
        Assert.Equal(("WPA/WPA2 802.1X (version not readable)", "enterprise"), (Str(Named(d, "ssids", "ZZZQA Office"), "security"), Str(Named(d, "ssids", "ZZZQA Office"), "securityClass")));
        Assert.DoesNotContain("allows WPA (version 1)", J(d["findings"]), StringComparison.Ordinal);
        // Open and WEP do not need the table.
        Assert.Equal("WEP", Str(Named(d, "ssids", "ZZZQA Old"), "security"));
    }

    [Fact]
    public void Allow_list_matches_the_reader_and_secrets_stay_blocked()
    {
        Assert.Equal(Columns.Order(StringComparer.Ordinal), SafeSnmp.WlanRoots.Order(StringComparer.Ordinal));
        Assert.All(Columns, c => Assert.True(SafeSnmp.IsAllowed(c + ".1"), c));
        Assert.All(SecretCells, s => Assert.False(SafeSnmp.IsAllowed(s), s));
        // The block itself: even under a broad allowance of the vendor tree every key cell stays blocked.
        Assert.All(SecretCells, s => Assert.False(SafeSnmp.IsAllowed(s, ["1.3.6.1.4.1"], SafeSnmp.DeniedRoots), s));
        Assert.True(SafeSnmp.IsAllowed($"{EssSsid}.2", ["1.3.6.1.4.1"], SafeSnmp.DeniedRoots));
        // For the vendor tree of a Cisco device (capture): credentials of CISCO-LWAPP-AP-MIB, clients and rogues.
        string[] lwapp =
        [
            "1.3.6.1.4.1.9.9.513.1.1.1.1.37.1", "1.3.6.1.4.1.9.9.513.1.1.1.1.87.1", "1.3.6.1.4.1.9.9.513.1.8.1.2.1", "1.3.6.1.4.1.9.9.513.1.8.1.4.1","1.3.6.1.4.1.9.9.513.1.11.5.0",
            "1.3.6.1.4.1.9.9.513.1.16.1.1.3.1", "1.3.6.1.4.1.9.9.513.1.16.1.1.4.1", "1.3.6.1.4.1.9.9.513.1.16.1.1.5.1", "1.3.6.1.4.1.9.9.513.1.16.1.1.39.1",
            "1.3.6.1.4.1.9.9.513.1.16.1.1.40.1", "1.3.6.1.4.1.9.9.513.1.17.1.1.10.1", "1.3.6.1.4.1.14179.2.1.7.1.1.1", "1.3.6.1.4.1.14179.2.5.9.1.2.1",
            "1.3.6.1.4.1.14179.1.2.5.6.1.1.1",
        ];
        Assert.All(lwapp, s => Assert.False(SafeSnmp.IsAllowed(s, ["1.3.6.1.4.1"], SafeSnmp.DeniedRoots), s));
        Assert.True(SafeSnmp.IsAllowed("1.3.6.1.4.1.9.9.513.1.16.1.1.2.1", ["1.3.6.1.4.1"], SafeSnmp.DeniedRoots)); // Neighboring column
        // Counter-check to the block: same table, harmless column.
        Assert.True(SafeSnmp.IsAllowed($"{EssSsid}.2"));
    }

    [Theory]
    [InlineData("2.0.0.0.16.1", "02:00:00:00:10:01")]
    [InlineData("2.0.0.0.16", null)]
    [InlineData("2.0.0.0.16.1.7", null)]
    [InlineData("2.0.0.0.16.256", null)]
    public void Mac_from_an_index(string index, string? expected) => Assert.Equal(expected, MacIndex(index));

    [Theory]
    [InlineData("3.97.98.99", "abc")]
    [InlineData("4.97.98.99", null)] // Length does not match
    [InlineData("1.7", null)] // Control characters
    public void Text_from_an_index(string index, string? expected) => Assert.Equal(expected, StringIndex(index));

    [Fact]
    public void Bits_count_from_the_highest_bit() =>
        Assert.Equal((true, false, true, false), (Bit([0x80, 0x40], 0), Bit([0x80, 0x40], 1), Bit([0x80, 0x40], 9), Bit([0x80], 9)));

    [Fact]
    public async Task The_controller_appears_in_the_wlan_chapter()
    {
        await using var agent = Controller();
        var output = await Read(agent);
        var section = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "WLAN controllers");
        var text = string.Join("\n", UniFiTests.Texts([section]));
        Assert.Contains("zzzqa-wlc5520", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Depot", text, StringComparison.Ordinal);
        Assert.Contains("WPA versions and key management not readable", text, StringComparison.Ordinal);
    }
}
