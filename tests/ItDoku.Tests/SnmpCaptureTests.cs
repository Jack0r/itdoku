using System.Text;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Snmp;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Snmp;

namespace ItDoku.Tests;

/// <summary>
/// SNMP capture: masking, snmprec format, vendor tree in the transport layer and the whole path "read → capture → replay" with
/// the <see cref="SnmpTestAgent"/>. Invented devices only. Not verifiable locally: snmpsim itself (the format is written from
/// its documentation and replayed with the own agent) and real vendor trees.
/// </summary>
public sealed class SnmpCaptureTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "zzzqa-capture-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    // ---------- Masking: addresses ----------

    private static uint Ip(string s) => s.Split('.').Aggregate(0u, (a, p) => (a << 8) | uint.Parse(p));

    private static string Ip(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";

    private static int CommonPrefix(uint a, uint b) => a == b ? 32 : System.Numerics.BitOperations.LeadingZeroCount(a ^ b);

    [Fact]
    public void Addresses_keep_their_subnets_last_octet_and_range()
    {
        var m = new SnmpMasker(Key);
        var rnd = new Random(7);
        var seen = new Dictionary<uint, uint>();
        for (var i = 0; i < 20_000; i++)
        {
            var a = (uint)rnd.NextInt64(0, 1L << 32);
            var b = (a & 0xFFFF_0000) | (uint)rnd.Next(0, 1 << 16); // often the same /16
            var (ma, mb) = (m.MapIp(a), m.MapIp(b));
            // Prefix-preserving in the first 24 bits, last octet unchanged.
            Assert.Equal(Math.Min(CommonPrefix(a, b), 24), Math.Min(CommonPrefix(ma, mb), 24));
            Assert.Equal(a & 255, ma & 255);
            // Unique: no two addresses map to the same one.
            if (seen.TryGetValue(ma, out var other)) Assert.Equal(other, a);
            seen[ma] = a;
            Assert.Equal(IsPrivate(a), IsPrivate(ma));
        }
    }

    private static bool IsPrivate(uint ip) =>
        ip >> 24 == 10 || ip >> 20 == Ip("172.16.0.0") >> 20 || ip >> 16 == Ip("192.168.0.0") >> 16 || ip >> 22 == Ip("100.64.0.0") >> 22;

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("169.254.10.20")]
    [InlineData("224.0.0.5")]
    [InlineData("255.255.255.255")]
    [InlineData("255.255.255.0")] // netmask (ipAdEntNetMask)
    [InlineData("255.255.240.0")]
    public void Special_addresses_and_masks_stay(string address) => Assert.Equal(address, Ip(new SnmpMasker(Key).MapIp(Ip(address))));

    [Theory]
    [InlineData("192.0.2.10")]
    [InlineData("10.1.2.3")]
    [InlineData("203.0.113.7")]
    public void Ordinary_addresses_change_and_the_key_decides(string address)
    {
        var a = Ip(address);
        Assert.NotEqual(a, new SnmpMasker(Key).MapIp(a));
        // The same key gives the same result (across devices), a different one something else.
        Assert.Equal(new SnmpMasker(Key).MapIp(a), new SnmpMasker(Key).MapIp(a));
        Assert.NotEqual(new SnmpMasker(Key).MapIp(a), new SnmpMasker([.. Key.Reverse()]).MapIp(a));
    }

    [Fact]
    public void Macs_keep_the_vendor_part_and_stay_unique()
    {
        var m = new SnmpMasker(Key);
        var seen = new HashSet<ulong>();
        for (ulong low = 0; low < 5000; low++)
        {
            var mac = 0x00155D_000000ul | (low * 2731 & 0xFFFFFF); // Hyper-V prefix
            var mapped = m.MapMac(mac);
            Assert.Equal(mac >> 24, mapped >> 24);
            Assert.True(seen.Add(mapped));
        }
        Assert.NotEqual(0x00155D_123456ul, m.MapMac(0x00155D_123456ul));
        Assert.Equal(0xFFFF_FFFF_FFFFul, m.MapMac(0xFFFF_FFFF_FFFFul));
    }

    // ---------- Masking: names and texts ----------

    [Fact]
    public void Names_map_label_by_label_ignoring_case()
    {
        var m = new SnmpMasker(Key);
        var short_ = m.MapName("zzzqa-SW1");
        var full = m.MapName("zzzqa-sw1.zzzqa-company.local");
        Assert.Equal(short_, full.Split('.')[0]);
        Assert.Equal(3, full.Split('.').Length);
        Assert.DoesNotContain("sw1", full, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("zzzqa-", short_, StringComparison.Ordinal);
    }

    [Fact]
    public void Texts_lose_known_names_addresses_macs_and_mails_but_keep_versions()
    {
        var m = new SnmpMasker(Key);
        m.Learn([new SnmpValue("1.3.6.1.2.1.1.5.0", "zzzqa-core1", "OctetString", Encoding.UTF8.GetBytes("zzzqa-core1")),
                 new SnmpValue("1.3.6.1.2.1.4.20.1.2.203.0.113.9", "1", "Integer32")], "192.0.2.1", "zzzqa-core1.zzzqa-company.local");
        var text = m.Scrub("Uplink to ZZZQA-CORE1 (192.0.2.1, 203.0.113.9, 10.9.8.7) Admin zzzqa@company.example, MAC 00:11:22:33:44:55, "
                           + "0011.2233.4455, Version 16.10.0.9 from 203.0.113.250, Serial number 001122AABBCC");
        foreach (var leak in new[] { "core1", "192.0.2.1", "203.0.113.9", "10.9.8.7", "zzzqa@company", "33:44:55", "2233.4455" })
            Assert.DoesNotContain(leak, text, StringComparison.OrdinalIgnoreCase);
        // Vendor part and notation remain.
        Assert.Contains("MAC 00:11:22:", text, StringComparison.Ordinal);
        Assert.Contains(", 0011.22", text, StringComparison.Ordinal);
        // Version numbers and unknown public addresses look alike: they remain; twelve digits without separators too.
        Assert.Contains("Version 16.10.0.9", text, StringComparison.Ordinal);
        Assert.Contains("203.0.113.250", text, StringComparison.Ordinal);
        Assert.Contains("001122AABBCC", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Generic_name_parts_are_not_replaced_in_texts()
    {
        var m = new SnmpMasker(Key);
        m.Learn([], "zzzqa-dc1.local", null);
        Assert.Equal("Local Area Connection", m.Scrub("Local Area Connection"));
        Assert.DoesNotContain("dc1", m.Scrub("Server zzzqa-dc1"), StringComparison.Ordinal); // Counter-check
    }

    [Fact]
    public void Serials_keep_length_and_character_classes()
    {
        var m = new SnmpMasker(Key);
        var masked = m.Shape("FOC2231X0AB-12");
        Assert.NotEqual("FOC2231X0AB-12", masked);
        Assert.Equal(14, masked.Length);
        for (var i = 0; i < masked.Length; i++)
        {
            var (o, n) = ("FOC2231X0AB-12"[i], masked[i]);
            Assert.True(char.IsAsciiDigit(o) ? char.IsAsciiDigit(n) : char.IsAsciiLetterUpper(o) ? char.IsAsciiLetterUpper(n) : o == n, $"position {i}");
        }
    }

    [Fact]
    public void Indexes_lose_addresses_and_macs_but_not_masks()
    {
        var m = new SnmpMasker(Key);
        var arp = new SnmpValue("1.3.6.1.2.1.4.22.1.2.10.192.0.2.20", "x", "OctetString", [0x02, 0x00, 0x5E, 0xDD, 0x00, 0x20]);
        var fdb = new SnmpValue("1.3.6.1.2.1.17.7.1.2.2.1.2.10.2.0.94.221.0.32", "1", "Integer32");
        var route = new SnmpValue("1.3.6.1.2.1.4.24.4.1.5.192.0.2.0.255.255.255.0.0.192.0.2.1", "10", "Integer32");
        m.Learn([arp, fdb, route], "127.0.0.1", null);

        var arpOid = m.Mask(arp).Oid;
        Assert.StartsWith("1.3.6.1.2.1.4.22.1.2.10.", arpOid, StringComparison.Ordinal);
        Assert.DoesNotContain("192.0.2.20", arpOid, StringComparison.Ordinal);
        Assert.EndsWith(".20", arpOid, StringComparison.Ordinal); // last octet remains
        // The same MAC as a value (ARP) and in the index (MAC table) is replaced identically.
        var mac = m.Mask(arp).Raw!;
        Assert.Equal([0x02, 0x00, 0x5E], mac[..3]);
        Assert.EndsWith("." + string.Join(".", mac), m.Mask(fdb).Oid, StringComparison.Ordinal);
        Assert.DoesNotContain("94.221.0.32", m.Mask(fdb).Oid, StringComparison.Ordinal);
        var routeOid = m.Mask(route).Oid;
        Assert.Contains(".255.255.255.0.0.", routeOid, StringComparison.Ordinal);
        Assert.DoesNotContain("192.0.2.1", routeOid, StringComparison.Ordinal);
        // Unknown values remain (counter-check: the replacement depends on what was learned).
        Assert.Equal("1.3.6.1.2.1.4.22.1.2.10.198.51.100.9", m.MaskOid("1.3.6.1.2.1.4.22.1.2.10.198.51.100.9"));
    }

    [Theory]
    [InlineData("1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.", "203.0.113.77")] // lldpRemManAddrTable with length position
    [InlineData("1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.", "203.0.113.78")] // without length position
    [InlineData("1.0.8802.1.1.2.1.3.8.1.3.1.4.", "203.0.113.79")] // lldpLocManAddrTable
    [InlineData("1.0.8802.1.1.2.1.3.8.1.3.1.", "203.0.113.80")]
    public void Lldp_management_addresses_only_in_the_index_are_learned_and_masked(string prefix, string address)
    {
        // The neighbor's address is only in the index (the value is the interface subtype).
        var value = new SnmpValue(prefix + address, "2", "Integer32");
        var m = new SnmpMasker(Key);
        m.Learn([value], "127.0.0.1", null);
        var oid = m.Mask(value).Oid;
        Assert.StartsWith(prefix, oid, StringComparison.Ordinal); // subtype, length, TimeMark and port remain
        Assert.DoesNotContain(address, oid, StringComparison.Ordinal);
        Assert.EndsWith("." + address.Split('.')[3], oid, StringComparison.Ordinal);
        // The same address in texts and other tables is replaced identically.
        Assert.DoesNotContain(address, m.Scrub($"Neighbor {address}"), StringComparison.Ordinal);
        // Counter-check: the same address at a position that fits no subtype is not learned.
        var wrong = new SnmpMasker(Key);
        var arcs = (prefix + address).Split('.');
        arcs[prefix.StartsWith("1.0.8802.1.1.2.1.4.", StringComparison.Ordinal) ? 14 : 11] = "9"; // subtype
        wrong.Learn([new SnmpValue(string.Join(".", arcs), "2", "Integer32")], "127.0.0.1", null);
        Assert.Contains(address, wrong.Scrub($"Neighbor {address}"), StringComparison.Ordinal);
    }

    [Fact]
    public void Lldp_ipv6_management_addresses_in_the_index_are_masked()
    {
        const string prefix = "1.0.8802.1.1.2.1.4.2.1.3.0.1.1.2.16.";
        const string address = "32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.5"; // 2001:db8::5
        var value = new SnmpValue(prefix + address, "2", "Integer32");
        var m = new SnmpMasker(Key);
        m.Learn([value], "127.0.0.1", null);
        var oid = m.Mask(value).Oid;
        Assert.StartsWith(prefix + "32.1.", oid, StringComparison.Ordinal); // address type remains
        Assert.NotEqual(prefix + address, oid);
        Assert.Equal(prefix + address, new SnmpMasker(Key).MaskOid(prefix + address)); // Counter-check: unchanged without learning
    }

    [Fact]
    public void Standard_indexes_are_masked_only_at_known_positions()
    {
        var m = new SnmpMasker(Key);
        m.Learn([new SnmpValue("1.3.6.1.2.1.4.20.1.2.10.1.2.3", "1", "Integer32")], "127.0.0.1", null);
        // A sequence that happens to be equal in a standard table (counter, ifIndex sequences): remains.
        Assert.Equal("1.3.6.1.2.1.31.1.1.1.6.10.1.2.3", m.MaskOid("1.3.6.1.2.1.31.1.1.1.6.10.1.2.3"));
        // In vendor trees the index structure is unknown: there everywhere from the third position below the number.
        var vendor = m.MaskOid("1.3.6.1.4.1.99999.1.1.10.1.2.3");
        Assert.NotEqual("1.3.6.1.4.1.99999.1.1.10.1.2.3", vendor);
        Assert.StartsWith("1.3.6.1.4.1.99999.1.1.10.", vendor, StringComparison.Ordinal);
        // Also OID values that point to such rows.
        Assert.Equal(vendor, m.Mask(new SnmpValue("1.3.6.1.4.1.99999.2.0", "1.3.6.1.4.1.99999.1.1.10.1.2.3", "ObjectIdentifier")).Value);
        // Counter-check: replaced at the known position.
        Assert.NotEqual("1.3.6.1.2.1.4.20.1.2.10.1.2.3", m.MaskOid("1.3.6.1.2.1.4.20.1.2.10.1.2.3"));
    }

    [Fact]
    public void Latin1_texts_lose_mails_and_customer_names()
    {
        var m = new SnmpMasker(Key);
        m.LearnCustomer("ZZZ QA Acmeworks GmbH");
        var bytes = Encoding.Latin1.GetBytes("Gebäude Acmeworks, zzzqa@acme.example"); // German word with umlaut on purpose: Latin-1 encoding
        var masked = m.Mask(new SnmpValue("1.3.6.1.4.1.99999.3.0", "x", "OctetString", bytes));
        var text = Encoding.Latin1.GetString(masked.Raw!);
        Assert.StartsWith("Gebäude ", text, StringComparison.Ordinal); // remains Latin-1
        Assert.DoesNotContain("Acmeworks", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("acme.example", text, StringComparison.Ordinal);
        Assert.Contains("GmbH", m.Scrub("Sample GmbH"), StringComparison.Ordinal); // Counter-check: legal form remains
    }

    [Fact]
    public void Serials_inside_descriptions_and_dashed_macs_are_replaced()
    {
        var m = new SnmpMasker(Key);
        m.Learn([new SnmpValue("1.3.6.1.2.1.47.1.1.1.1.11.1", "ZZZQA12345", "OctetString", Encoding.ASCII.GetBytes("ZZZQA12345")),
                 new SnmpValue("1.3.6.1.2.1.17.1.1.0", "x", "OctetString", [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])], "127.0.0.1", null);
        var text = m.Scrub("Chassis ZZZQA12345, Basis 001122-334455, 0011-2233-4455, 00-11-22-33-44-55");
        Assert.DoesNotContain("ZZZQA12345", text, StringComparison.Ordinal);
        Assert.DoesNotContain("334455", text, StringComparison.Ordinal);
        Assert.DoesNotContain("2233-4455", text, StringComparison.Ordinal);
        Assert.DoesNotContain("33-44-55", text, StringComparison.Ordinal);
        Assert.Contains("Chassis ", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Profile_identifier_and_customer_name_columns_are_known()
    {
        var serials = SnmpMasker.ProfileSerialColumns().ToList();
        var names = SnmpMasker.ProfileNameColumns().ToList();
        Assert.Contains(serials, c => c.StartsWith("1.3.6.1.4.1.674.", StringComparison.Ordinal)); // Dell service tag
        Assert.Contains(names, c => c.StartsWith("1.3.6.1.4.1.6574.", StringComparison.Ordinal)); // Synology raidName
        Assert.Contains(names, c => c.StartsWith("1.3.6.1.4.1.12356.", StringComparison.Ordinal)); // Fortinet HA
        // Counter-check: the vendors' model names remain readable.
        Assert.DoesNotContain("1.3.6.1.4.1.6574.1.5.1", names);
    }

    [Fact]
    public void Lldp_port_ids_are_macs_only_when_they_are_not_text()
    {
        var m = new SnmpMasker(Key);
        const string portId = "1.0.8802.1.1.2.1.4.1.1.7.0.51.1";
        var name = new SnmpValue(portId, "Gi0/10", "OctetString", Encoding.ASCII.GetBytes("Gi0/10"));
        var mac = new SnmpValue(portId, "x", "OctetString", [0x02, 0x00, 0x5E, 0xCC, 0x00, 0x07]);
        Assert.Equal("Gi0/10", m.Mask(name).Value);
        Assert.NotEqual(mac.Raw, m.Mask(mac).Raw);
    }

    // ---------- snmprec ----------

    [Fact]
    public void Snmprec_is_sorted_numerically_deduplicated_and_typed()
    {
        var text = Snmprec.Write(
        [
            new("1.3.6.1.2.1.10.1.0", "-5", "Integer32"),
            new("1.3.6.1.2.1.2.1.0", "old", "OctetString", Encoding.ASCII.GetBytes("old")),
            new("1.3.6.1.2.1.2.1.0", "zzzqa Port", "OctetString", Encoding.ASCII.GetBytes("zzzqa Port")),
            new("1.3.6.1.2.1.2.2.0", "x", "OctetString", [0x00, 0x15, 0x5D, 0x01]),
            new("1.3.6.1.2.1.2.3.0", "a|b", "OctetString", Encoding.ASCII.GetBytes("a|b")),
            new("1.3.6.1.2.1.2.4.0", "", "OctetString", []),
            new("1.3.6.1.2.1.2.5.0", " rand", "OctetString", Encoding.ASCII.GetBytes(" rand")),
            new("1.3.6.1.2.1.4.20.1.3.192.0.2.10", "255.255.255.0", "IPAddress"),
            new("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.9.1.1", "ObjectIdentifier"),
            new("1.3.6.1.2.1.1.3.0", "8640099", "TimeTicks"),
            new("1.3.6.1.2.1.31.1.1.1.6.1", "18446744073709551615", "Counter64"),
            new("1.3.6.1.2.1.2.2.1.10.1", "4294967295", "Counter32"),
            new("1.3.6.1.2.1.2.2.1.5.1", "1000", "Gauge32"),
            new("1.3.6.1.2.1.99.1.0", "x", "Opaque"),
        ]);
        Assert.Equal(
        [
            "1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.9.1.1",
            "1.3.6.1.2.1.1.3.0|67|8640099",
            "1.3.6.1.2.1.2.1.0|4|zzzqa Port",
            "1.3.6.1.2.1.2.2.0|4x|00155d01",
            "1.3.6.1.2.1.2.2.1.5.1|66|1000",
            "1.3.6.1.2.1.2.2.1.10.1|65|4294967295",
            "1.3.6.1.2.1.2.3.0|4x|617c62",
            "1.3.6.1.2.1.2.4.0|4|",
            "1.3.6.1.2.1.2.5.0|4x|2072616e64",
            "1.3.6.1.2.1.4.20.1.3.192.0.2.10|64|255.255.255.0",
            "1.3.6.1.2.1.10.1.0|2|-5",
            "1.3.6.1.2.1.31.1.1.1.6.1|70|18446744073709551615",
        ], text.TrimEnd('\n').Split('\n'));

        // The test agent replays it (throws on unknown).
        _ = new SnmpTestAgent().LoadSnmprec(text);
        Assert.Throws<FormatException>(() => new SnmpTestAgent().LoadSnmprec("1.3.6.1.2.1.1.1.0|99|x\n")); // Counter-check
    }

    // ---------- Vendor tree in the transport layer ----------

    private const string CiscoConfig = "1.3.6.1.4.1.9.9.43"; // blocked (ciscoConfigManMIB)

    private static TransportSettings Transport(bool allowVendorWalk) => new(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink())
    {
        Timeout = TimeSpan.FromSeconds(5), AllowSnmpVendorWalk = allowVendorWalk,
    };

    private static SnmpTestAgent VendorAgent()
    {
        var a = SnmpCollectorTests.MinimalAgent();
        a.SetText("1.3.6.1.4.1.9.2.1.1.0", "zzzqa-value-a").SetText("1.3.6.1.4.1.9.9.42.1.0", "zzzqa-value-b")
            .SetText($"{CiscoConfig}.1.1.0", "zzzqa-secret-1").SetText($"{CiscoConfig}.1.2.0", "zzzqa-secret-2").SetText($"{CiscoConfig}.2.1.0", "zzzqa-secret-3")
            .SetText("1.3.6.1.4.1.9.9.44.1.0", "zzzqa-value-c")
            .SetText("1.3.6.1.4.1.10.1.0", "zzzqa-other-vendor")
            .SetText("1.3.6.1.6.3.15.1.2.2.1.2.1", "zzzqa-usm");
        return a;
    }

    [Fact]
    public async Task Vendor_walk_skips_denied_trees_after_at_most_one_object()
    {
        await using var agent = VendorAgent();
        var recorded = new List<SnmpValue>();
        var snmp = await SafeSnmp.CreateAsync(Transport(true), "127.0.0.1", SnmpCollectorTests.V2(), Ct, agent.Port, recorded.Add);

        var walk = await snmp.WalkVendorTreeAsync("1.3.6.1.4.1.9", Ct);

        Assert.Equal(["zzzqa-value-a", "zzzqa-value-b", "zzzqa-value-c"], walk.Values.Select(v => v.Value));
        Assert.Equal(1, walk.SkippedDenied);
        Assert.False(walk.Truncated);
        // The device read exactly the first object of the blocked tree, no more; none of it was returned or captured.
        var servedDenied = agent.Served.Where(o => SafeSnmp.IsUnder(o, CiscoConfig)).ToList();
        Assert.Equal([$"{CiscoConfig}.1.1.0"], servedDenied);
        Assert.Equal(walk.Values.Select(v => v.Oid), recorded.Select(v => v.Oid));
        // The value beyond the vendor tree (overhang) is not taken over.
        Assert.DoesNotContain(recorded, v => v.Value == "zzzqa-other-vendor");
    }

    [Fact]
    public async Task Vendor_walk_stops_at_the_value_limit()
    {
        await using var agent = VendorAgent();
        var snmp = await SafeSnmp.CreateAsync(Transport(true), "127.0.0.1", SnmpCollectorTests.V2(), Ct, agent.Port);
        var walk = await snmp.WalkVendorTreeAsync("1.3.6.1.4.1.9", Ct, maxValues: 2);
        Assert.True(walk.Truncated);
        Assert.Equal(2, walk.Values.Count);
    }

    [Fact]
    public async Task Vendor_walk_needs_the_run_switch_and_sends_nothing_without()
    {
        await using var agent = VendorAgent();
        var snmp = await SafeSnmp.CreateAsync(Transport(false), "127.0.0.1", SnmpCollectorTests.V2(), Ct, agent.Port);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.WalkVendorTreeAsync("1.3.6.1.4.1.9", Ct));
        Assert.Empty(agent.Requests);
        // The setting survives changing the timeout (this is how the collector creates its connection).
        Assert.True(Transport(true).WithTimeout(TimeSpan.FromSeconds(1)).AllowSnmpVendorWalk);
        Assert.False(Transport(false).WithTimeout(TimeSpan.FromSeconds(1)).AllowSnmpVendorWalk);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.9", true)]
    [InlineData("1.3.6.1.4.1.99999", true)]
    [InlineData("1.3.6.1.4.1.9.9", false)] // whole vendor trees only
    [InlineData("1.3.6.1.4.1", false)]
    [InlineData("1.3.6.1.2.1", false)]
    [InlineData("1.3.6.1.6.3", false)]
    [InlineData("1.3.6.1.4.1.8072", false)] // Net-SNMP: nsExtend executes commands
    [InlineData("1.3.6.1.4.1.2021", false)] // UCD: extTable
    [InlineData("1.3.6.1.4.1.14988", false)] // MikroTik: scripts
    [InlineData("1.3.6.1.4.1.318", false)] // APC: users and passwords of the network card
    [InlineData("1.3.6.1.4.1.534", false)] // Eaton
    [InlineData("1.3.6.1.4.1.705", false)] // MGE
    [InlineData("1.3.6.1.4.1.3180", true)] // Counter-check: only the tree itself
    [InlineData("1.3.6.1.4.1.09", false)]
    public async Task Vendor_roots_are_checked(string root, bool allowed)
    {
        Assert.Equal(allowed, SafeSnmp.VendorWalkRefusal(root) is null);
        if (allowed) return;
        await using var agent = VendorAgent();
        var snmp = await SafeSnmp.CreateAsync(Transport(true), "127.0.0.1", SnmpCollectorTests.V2(), Ct, agent.Port);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.WalkVendorTreeAsync(root, Ct));
        Assert.Empty(agent.Requests);
    }

    [Fact]
    public void Read_effect_roots_are_denied_and_successor_skips_the_subtree()
    {
        Assert.All(SafeSnmp.ReadEffectRoots, r => Assert.Contains(r, SafeSnmp.DeniedRoots));
        Assert.Equal("1.3.6.1.4.1.9.9.44", SafeSnmp.Successor(CiscoConfig));
    }

    // ---------- Collector ----------

    private static async Task<CollectorOutput> Collect(SnmpTestAgent agent, SnmpCaptureStore? capture, string label, bool allowVendorWalk = false)
    {
        // Both test agents run on 127.0.0.1: make them distinguishable in the output (for the map); the connection uses
        // ctx.Target.
        var output = new CollectorOutput { Collector = "snmp", Target = label, Category = CollectorCategory.Network };
        var ctx = new CollectContext(new Target { Address = "127.0.0.1" }, SnmpCollectorTests.V2(), Transport(allowVendorWalk), output, _ => { }, Ct)
        {
            SnmpCapture = capture,
        };
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return output;
    }

    private SnmpCaptureStore Store(SnmpCaptureMode mode = SnmpCaptureMode.Read, byte[]? key = null, string? dir = null) =>
        new(mode, dir ?? _dir, [], null, key ?? Key);

    [Fact]
    public async Task Capture_of_read_values_sends_no_extra_request()
    {
        await using var plain = SnmpCollectorTests.Switch();
        await using var captured = SnmpCollectorTests.Switch();
        await Collect(plain, null, "a");
        var store = Store();
        await Collect(captured, store, "b");

        Assert.Equal(plain.Requests.Select(r => string.Join(",", r.Oids)), captured.Requests.Select(r => string.Join(",", r.Oids)));
        var device = Assert.Single(store.Devices);
        Assert.Null(device.VendorTree);
        // What ITDoku does not read anyway (decoy in the vendor tree) is not in the capture either.
        Assert.DoesNotContain(device.Values, v => v.Oid.StartsWith("1.3.6.1.4.1.9.2.", StringComparison.Ordinal));
        Assert.Contains(device.Values, v => v.Oid == SnmpCollectorTests.SysName);
    }

    [Fact]
    public async Task Vendor_tree_capture_reads_the_vendor_tree_last()
    {
        await using var agent = SnmpCollectorTests.Switch();
        var store = Store(SnmpCaptureMode.VendorTree);
        var output = await Collect(agent, store, "a", allowVendorWalk: true);

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings); // The capture is not in the document.
        var device = Assert.Single(store.Devices);
        Assert.StartsWith("read (1.3.6.1.4.1.9)", device.VendorTree, StringComparison.Ordinal);
        Assert.Contains(device.Values, v => v.Oid == "1.3.6.1.4.1.9.2.1.1.0");
        // Only after everything else (the collector last reads ipForwarding and the device profile).
        var requests = agent.Requests.Select(r => string.Join(",", r.Oids)).ToList();
        Assert.True(requests.IndexOf("1.3.6.1.4.1.9") > requests.IndexOf("1.3.6.1.2.1.4.1.0"));
        Assert.True(requests.IndexOf("1.3.6.1.2.1.4.1.0") >= 0);
    }

    [Fact]
    public async Task Aireos_controllers_are_masked_and_get_no_vendor_walk()
    {
        await using var agent = AireOsTests.Controller();
        var store = Store(SnmpCaptureMode.VendorTree);
        var output = await Collect(agent, store, "a", allowVendorWalk: true);
        Assert.NotNull(output.Data["wlan"]);

        // No walk of the Cisco tree: the remaining CISCO-LWAPP-MIBs (AAA, clients) have not been researched and are not
        // blocked.
        var device = Assert.Single(store.Devices);
        Assert.Contains("Cisco WLAN controller", device.VendorTree, StringComparison.Ordinal);
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains("1.3.6.1.4.1.9"));
        Assert.Equal(1, store.WriteAll());
        var file = await File.ReadAllTextAsync(Assert.Single(Directory.GetFiles(_dir, "*.snmprec")), Ct);
        // Serial numbers, AP names, SSIDs, AP groups, profiles, interface and account names (also in the index), AP MACs in
        // the index.
        foreach (var text in new[] { "ZZZQA5520SN", "ZZZQAAP1", "zzzqa-ap-a", "ZZZQA Office", "ZZZQA-Group-1", "ZZZQA-Corp", "zzzqa-office", "ZZZCANARY" })
            Assert.DoesNotContain(text, file, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(".11.122.122.122.113.97.45.97.100.109.105.110|", file, StringComparison.Ordinal); // "zzzqa-admin" in the index
        Assert.DoesNotContain(".2.0.0.0.16.1|", file, StringComparison.Ordinal);
        // Counter-check: the columns are masked in the capture, the model (no customer data) unchanged.
        Assert.Contains("1.3.6.1.4.1.14179.2.2.1.1.3.2.0.0.", file, StringComparison.Ordinal);
        Assert.Contains("1.3.6.1.4.1.14179.2.5.11.1.3.", file, StringComparison.Ordinal);
        Assert.Contains("AIR-CT5520-K9", file, StringComparison.Ordinal);
        Assert.Contains(device.Values, v => v.Value == "ZZZQA5520SN");
        Assert.Contains(device.Values, v => v.Oid.EndsWith(".11.122.122.122.113.97.45.97.100.109.105.110", StringComparison.Ordinal));
    }

    [Fact]
    public void Aireos_names_in_an_index_are_replaced_even_when_malformed()
    {
        var m = new SnmpMasker(Key);
        const string user = "1.3.6.1.4.1.14179.2.5.11.1.3.";
        var good = m.MaskOid(user + "5.122.122.122.113.97"); // "zzzqa"
        var broken = m.MaskOid(user + "9.122.122.122.113.97"); // length does not match
        var wide = m.MaskOid(user + "2.300.97"); // position above 255
        Assert.All(new[] { good, broken, wide }, o => Assert.StartsWith(user + "21.122.122.122.113.97.45.116.101.120.116.45", o, StringComparison.Ordinal));
        Assert.DoesNotContain(".122.122.122.113.97", good[(user.Length + 3)..].Replace("122.122.122.113.97.45.116.101.120.116.45", "", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.NotEqual(good, broken);
        // Value and index of the same name are replaced identically (bsnDot11EssInterfaceName refers to the index).
        var value = m.Mask(new SnmpValue("1.3.6.1.4.1.14179.2.1.1.1.42.1", "zzzqa", "OctetString", Encoding.UTF8.GetBytes("zzzqa")));
        Assert.Equal(good[user.Length..], $"{value.Value.Length}." + string.Join('.', value.Value.Select(c => (int)c)));
        // Counter-check: tables without a name in the index remain unchanged.
        Assert.Equal("1.3.6.1.4.1.14179.2.5.1.1.2.5", m.MaskOid("1.3.6.1.4.1.14179.2.5.1.1.2.5"));
    }

    [Fact]
    public void A_printable_ap_ethernet_mac_is_still_masked()
    {
        var m = new SnmpMasker(Key);
        var mac = new SnmpValue("1.3.6.1.4.1.14179.2.2.1.1.33.2.0.0.0.16.1", "ZZQA!a", "OctetString", "ZZQA!a"u8.ToArray());
        m.Learn([mac], "192.0.2.1", null);
        var masked = m.Mask(mac);
        Assert.Equal(mac.Raw![..3], masked.Raw![..3]); // vendor part remains
        Assert.NotEqual(mac.Raw, masked.Raw);
        // Counter-check: the same text in any vendor column remains text (is not learned as a MAC).
        var other = new SnmpMasker(Key);
        var text = mac with { Oid = "1.3.6.1.4.1.14179.2.2.1.1.8.2.0.0.0.16.1" };
        other.Learn([text], "192.0.2.1", null);
        Assert.Equal("ZZQA!a", other.Mask(text).Value);
    }

    [Fact]
    public async Task Catalyst_9800_and_airespace_trees_get_no_vendor_walk()
    {
        await using var agent = SnmpCollectorTests.MinimalAgent(bridgeMac: false).SetOid("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.9.1.2530");
        var store = Store(SnmpCaptureMode.VendorTree);
        await Collect(agent, store, "a", allowVendorWalk: true);
        Assert.Contains("Cisco WLAN controller", Assert.Single(store.Devices).VendorTree, StringComparison.Ordinal);
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Contains("1.3.6.1.4.1.9"));
        Assert.NotNull(SafeSnmp.VendorWalkRefusal("1.3.6.1.4.1.14179"));
        Assert.Null(SafeSnmp.VendorWalkRefusal("1.3.6.1.4.1.9")); // Counter-check: other Cisco devices (see Vendor_tree_capture_reads_the_vendor_tree_last)
    }

    [Fact]
    public async Task Net_snmp_devices_get_no_vendor_walk()
    {
        await using var agent = SnmpCollectorTests.MinimalAgent().SetOid("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.8072.3.2.10")
            // Harmless object before it: the CDP walk of an empty table fetches exactly one object beyond 9.9.23 (see PoE
            // test).
            .SetText("1.3.6.1.4.1.1000.1.0", "zzzqa-filler")
            .SetText("1.3.6.1.4.1.8072.1.3.2.3.1.1.4.116.101.115.116", "zzzqa-command");
        var store = Store(SnmpCaptureMode.VendorTree);
        await Collect(agent, store, "a", allowVendorWalk: true);

        var device = Assert.Single(store.Devices);
        Assert.Contains("execute commands or scripts when read", device.VendorTree, StringComparison.Ordinal);
        Assert.DoesNotContain(agent.Served, o => o.StartsWith("1.3.6.1.4.1.8072.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Only_the_job_that_read_the_device_captures_it()
    {
        // Two addresses of the same device (same bridge MAC): the second job does not read and captures nothing.
        await using var agent = SnmpCollectorTests.Switch();
        var store = Store();
        var shared = new RunShared();
        foreach (var label in new[] { "a", "b" })
        {
            var output = new CollectorOutput { Collector = "snmp", Target = "127.0.0.1", Category = CollectorCategory.Network };
            var ctx = new CollectContext(new Target { Address = "127.0.0.1" }, SnmpCollectorTests.V2(), Transport(false), output, _ => { }, Ct,
                shared: shared) { SnmpCapture = store };
            await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        }
        Assert.Single(store.Devices);
        Assert.Equal(0, Store(dir: Path.Combine(_dir, "empty")).WriteAll()); // nothing read: no folder
        Assert.False(Directory.Exists(Path.Combine(_dir, "empty")));
    }

    [Fact]
    public async Task Job_timeout_during_the_vendor_walk_keeps_the_device_ok()
    {
        await using var agent = SnmpCollectorTests.Switch();
        agent.DropBulkFrom.Add("1.3.6.1.4.1.9"); // device stays silent in the vendor tree
        var audit = new MemoryAuditSink();
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(5), AllowSnmpVendorWalk = true };
        var store = Store(SnmpCaptureMode.VendorTree);
        using var job = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var output = new CollectorOutput { Collector = "snmp", Target = "127.0.0.1", Category = CollectorCategory.Network };
        var ctx = new CollectContext(new Target { Address = "127.0.0.1" }, SnmpCollectorTests.V2(), transport, output, _ => { }, job.Token)
        {
            SnmpCapture = store,
        };
        var run = new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, job.Token);
        await agent.BulkDropped.WaitAsync(Ct);
        await job.CancelAsync(); // timeout of the job
        await run;

        Assert.Equal(CollectStatus.Ok, output.Status);
        var device = Assert.Single(store.Devices);
        Assert.StartsWith("canceled (1.3.6.1.4.1.9)", device.VendorTree, StringComparison.Ordinal);
        Assert.Contains(device.Values, v => v.Oid == SnmpCollectorTests.SysName); // What was read remains
        Assert.Contains(audit.Entries, e => e.Operation.Contains("vendor tree", StringComparison.Ordinal)
                                            && e.Outcome.StartsWith("canceled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Values_with_credentials_are_dropped_and_user_and_customer_replaced()
    {
        const string community = "zzzqa-secret-community";
        var v3 = SnmpCollectorTests.V3("zzzqa-v3user");
        CapturedDevice Device() => new("k", "192.0.2.1", null,
        [
            new("1.3.6.1.2.1.1.5.0", "zzzqa-sw9", "OctetString", Encoding.UTF8.GetBytes("zzzqa-sw9")),
            new("1.3.6.1.4.1.99999.1.1.0", "x", "OctetString", Encoding.UTF8.GetBytes($"snmp-server community {community} RO")),
            new("1.3.6.1.4.1.99999.1.2." + string.Join(".", Encoding.ASCII.GetBytes(community)), "2", "Integer32"), // community in the index
            new("1.3.6.1.4.1.99999.1.3.0", "x", "OctetString", Encoding.UTF8.GetBytes("snmp-server user zzzqa-v3user")),
            new("1.3.6.1.4.1.99999.1.4.0", "x", "OctetString", Encoding.UTF8.GetBytes("Site Acmeworks Hall 2")),
            new("1.3.6.1.4.1.99999.1.5.0", "x", "OctetString", Encoding.UTF8.GetBytes("zzzqa harmless")),
            new("1.3.6.1.4.1.99999.1.6.0", "x", "OctetString", Encoding.UTF8.GetBytes($"auth {SnmpCollectorTests.AuthPass}")),
            new("1.3.6.1.4.1.99999.1.7.0", "x", "OctetString", Encoding.UTF8.GetBytes($"priv {SnmpCollectorTests.PrivPass}")),
        ], null);

        var store = new SnmpCaptureStore(SnmpCaptureMode.Read, _dir, [SnmpCollectorTests.V2(community), v3], "ZZZ QA Acmeworks GmbH", Key);
        store.Commit(Device());
        store.WriteAll();
        var file = await File.ReadAllTextAsync(Path.Combine(_dir, "01-unknown.snmprec"), Ct);
        foreach (var leak in new[] { community, "zzzqa-v3user", "Acmeworks", SnmpCollectorTests.AuthPass, SnmpCollectorTests.PrivPass })
            Assert.False(Contains(file, leak) || file.Contains(string.Join(".", Encoding.ASCII.GetBytes(leak)), StringComparison.Ordinal), leak);
        Assert.Contains("zzzqa harmless", file, StringComparison.Ordinal);
        Assert.Contains("1.3.6.1.4.1.99999.1.3.0|", file, StringComparison.Ordinal); // user replaced, value remains
        Assert.Contains("\"droppedWithCredentials\": 4", await File.ReadAllTextAsync(Path.Combine(_dir, "capture.json"), Ct), StringComparison.Ordinal);

        // Counter-check: without credentials and customer they are in the capture.
        var plain = new SnmpCaptureStore(SnmpCaptureMode.Read, Path.Combine(_dir, "without"), [], null, Key);
        plain.Commit(Device());
        plain.WriteAll();
        var plainFile = await File.ReadAllTextAsync(Path.Combine(_dir, "without", "01-unknown.snmprec"), Ct);
        Assert.True(Contains(plainFile, community));
        Assert.True(Contains(plainFile, "zzzqa-v3user"));
        Assert.True(Contains(plainFile, "Acmeworks"));
        Assert.True(Contains(plainFile, SnmpCollectorTests.AuthPass));
        Assert.True(Contains(plainFile, SnmpCollectorTests.PrivPass));
    }

    // ---------- Round trip ----------

    /// <summary>Invented router (zzzqa-core1), via LLDP on the switch from <see cref="SnmpCollectorTests.Switch"/>, routes
    /// between two networks.</summary>
    private static SnmpTestAgent Router()
    {
        const string If = "1.3.6.1.2.1.2.2.1";
        var a = new SnmpTestAgent(SnmpCollectorTests.Community)
            .SetText("1.3.6.1.2.1.1.5.0", "zzzqa-core1")
            .SetOid("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.2636.1.1.1.2.1")
            .SetText("1.3.6.1.2.1.1.6.0", "zzzqa Basement")
            .SetBytes(SnmpCollectorTests.BridgeAddress, [0x02, 0x00, 0x5E, 0xBB, 0x00, 0x01]);
        a.SetText($"{If}.2.1", "zzzqa ge-0/0/1").SetInteger($"{If}.3.1", 6).SetText($"{If}.2.2", "zzzqa ge-0/0/2").SetInteger($"{If}.3.2", 6);
        a.SetText("1.3.6.1.2.1.31.1.1.1.1.1", "zzzqa-ge-0/0/1").SetText("1.3.6.1.2.1.31.1.1.1.1.2", "zzzqa-ge-0/0/2");
        a.SetInteger("1.3.6.1.2.1.4.20.1.2.192.0.2.1", 1).SetIp("1.3.6.1.2.1.4.20.1.3.192.0.2.1", "255.255.255.0");
        a.SetInteger("1.3.6.1.2.1.4.20.1.2.198.51.100.1", 2).SetIp("1.3.6.1.2.1.4.20.1.3.198.51.100.1", "255.255.255.0");
        a.SetInteger("1.3.6.1.2.1.4.1.0", 1);
        // LLDP: neighbor zzzqa-sw1 (chassis = bridge MAC of the switch) on port 1
        const string Rem = "1.0.8802.1.1.2.1.4.1.1";
        a.SetInteger($"{Rem}.4.0.1.1", 4).SetBytes($"{Rem}.5.0.1.1", SnmpCollectorTests.BridgeMac)
            .SetInteger($"{Rem}.6.0.1.1", 5).SetText($"{Rem}.7.0.1.1", "Gi1/0/1").SetText($"{Rem}.9.0.1.1", "zzzqa-sw1");
        a.SetText("1.0.8802.1.1.2.1.3.7.1.3.1", "zzzqa-ge-0/0/1");
        return a;
    }

    private static (int Nodes, string Links, int Subnets, int Routers) Shape(IReadOnlyList<CollectorOutput> outputs)
    {
        var graph = NetworkMap.Build(outputs);
        var logical = LogicalMap.Build(outputs);
        string Kind(string id) => graph.Node(id).Kind == MapNodeKind.Unread ? "unread" : "read";
        var links = string.Join(";", graph.Links.Select(l => $"{Kind(l.A)}-{Kind(l.B)}:{l.Source}:{l.BothSides}").Order(StringComparer.Ordinal));
        return (graph.Nodes.Count, links, logical.Subnets.Count, logical.Graph.Nodes.Count(n => n.Kind == MapNodeKind.Network));
    }

    private async Task<List<CollectorOutput>> Replay(string dir)
    {
        var outputs = new List<CollectorOutput>();
        foreach (var file in Directory.GetFiles(dir, "*.snmprec").Order(StringComparer.Ordinal))
        {
            await using var agent = new SnmpTestAgent(SnmpCollectorTests.Community).LoadSnmprec(await File.ReadAllTextAsync(file, Ct));
            outputs.Add(await Collect(agent, null, Path.GetFileNameWithoutExtension(file)));
        }
        return outputs;
    }

    [Fact]
    public async Task Replayed_capture_gives_the_same_maps_without_customer_data()
    {
        var store = Store();
        List<CollectorOutput> original;
        await using (var sw = SnmpCollectorTests.Switch())
        await using (var router = Router())
            original = [await Collect(sw, store, "sw"), await Collect(router, store, "router")];
        Assert.Equal(2, store.WriteAll());

        var replayed = await Replay(_dir);
        var before = Shape(original);
        Assert.Contains("read-read:Lldp:True", before.Links, StringComparison.Ordinal); // Point of the comparison: a two-sided connection
        Assert.Equal(before, Shape(replayed));
        // Names match across devices: the switch's LLDP neighbor is named like the masked router.
        var routerName = (string?)replayed.Single(o => o.Target.Contains("juniper", StringComparison.Ordinal)).Data["snmp"]!["system"]!["name"];
        Assert.StartsWith("zzzqa-", routerName, StringComparison.Ordinal);
        Assert.Contains(replayed.Single(o => o.Target.Contains("cisco", StringComparison.Ordinal)).Data["snmp"]!["neighbors"]!.AsArray(),
            n => (string?)n!["name"] == routerName);

        // Leak search over all files, with a counter-check on the unmasked capture.
        var masked = string.Join("\n", Directory.GetFiles(_dir).Select(File.ReadAllText));
        var unmasked = string.Join("\n", store.Devices.Select(d => Snmprec.Write(d.Values)));
        foreach (var needle in Needles)
        {
            Assert.True(Contains(unmasked, needle), $"counter-check: {needle} missing from the unmasked capture");
            Assert.False(Contains(masked, needle), $"{needle} found in the masked capture");
        }
    }

    /// <summary>Customer data of the two test devices, as text, as OID positions and as hex.</summary>
    private static readonly string[] Needles =
    [
        "192.0.2.1|", "192.0.2.10", "192.0.2.20", "198.51.100.1", "c0000232", // addresses (CDP address 192.0.2.50 as hex)
        "02005eaa0001", "02005ebb0001", "02005edd0020", "17.7.1.2.2.1.2.10.2.0.0.0.0.1|", // MACs (bridge, ARP; MAC table in the index)
        "zzzqa-sw1", "zzzqa-core1", "zzzqa-phone1", "zzzqa server room", "zzzqa Basement", "zzzqa-net@example.test", "zzzqa Uplink", "ZZZQA0001",
    ];

    private static bool Contains(string text, string needle) =>
        text.Contains(needle, StringComparison.OrdinalIgnoreCase)
        // Text as hex (values that are not readable are hexadecimal in the file).
        || text.Contains(Convert.ToHexStringLower(Encoding.UTF8.GetBytes(needle)), StringComparison.Ordinal);

    [Fact]
    public async Task Different_keys_per_device_would_break_the_map()
    {
        // Counter-check for the round trip: one key per device instead of per run, and the two-sided connection is gone.
        var swStore = Store(dir: Path.Combine(_dir, "a"));
        var routerStore = Store(key: [.. Key.Reverse()], dir: Path.Combine(_dir, "b"));
        List<CollectorOutput> original;
        await using (var sw = SnmpCollectorTests.Switch())
        await using (var router = Router())
            original = [await Collect(sw, swStore, "sw"), await Collect(router, routerStore, "router")];
        swStore.WriteAll();
        routerStore.WriteAll();
        var replayed = (await Replay(Path.Combine(_dir, "a"))).Concat(await Replay(Path.Combine(_dir, "b"))).ToList();
        Assert.NotEqual(Shape(original).Links, Shape(replayed).Links);
    }

    [Fact]
    public async Task Overview_names_files_by_vendor_and_shows_only_masked_values()
    {
        var store = Store(SnmpCaptureMode.VendorTree);
        await using (var sw = SnmpCollectorTests.Switch())
            await Collect(sw, store, "sw", allowVendorWalk: true);
        store.WriteAll();
        Assert.True(File.Exists(Path.Combine(_dir, "01-cisco.snmprec")));
        var index = await File.ReadAllTextAsync(Path.Combine(_dir, "capture.json"), Ct);
        Assert.Contains("\"vendorTree\": \"read (1.3.6.1.4.1.9)", index, StringComparison.Ordinal);
        Assert.Contains("\"address\": \"127.0.0.1\"", index, StringComparison.Ordinal); // loopback remains
        Assert.DoesNotContain("zzzqa-sw1", index, StringComparison.Ordinal);
        Assert.Contains("check before passing it on", index, StringComparison.Ordinal);
    }

    // ---------- Run ----------

    [Theory]
    [InlineData(SnmpCaptureMode.Off, false)]
    [InlineData(SnmpCaptureMode.Read, false)]
    [InlineData(SnmpCaptureMode.VendorTree, true)]
    public void Run_session_opens_the_vendor_walk_only_when_chosen(SnmpCaptureMode mode, bool allowed)
    {
        var project = new ProjectDefinition { Customer = "ZZZ QA Capture", Ranges = ["127.0.0.1/32"], OutputDirectory = _dir, SnmpCapture = mode };
        using var session = new RunSession(project, new Progress<RunEvent>());
        Assert.Equal(allowed, session.Transport.AllowSnmpVendorWalk);
        Assert.Contains($"\"SnmpCapture\": \"{mode}\"", File.ReadAllText(Path.Combine(session.Store.Directory, "project.json")), StringComparison.Ordinal);
    }

    [Fact]
    public void Default_is_off() => Assert.Equal(SnmpCaptureMode.Off, new ProjectDefinition().SnmpCapture);
}
