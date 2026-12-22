using System.Text.Json.Nodes;
using ItDoku.Collectors.Snmp;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Storage systems via SNMP: Synology (Net-SNMP identifier, detection by probe) and QNAP with invented values in the <see
/// cref="SnmpTestAgent"/>, volumes from HOST-RESOURCES. OIDs from the Synology MIBs and the QNAP NAS-MIB (LibreNMS copies); not
/// verified against real devices.
/// </summary>
public sealed class StorageSnmpTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string Syno = "1.3.6.1.4.1.6574";
    private const string HrStorage = "1.3.6.1.2.1.25.2.3.1";
    private const string HrSwRun = "1.3.6.1.2.1.25.4.2.1.5.1"; // hrSWRunParameters: blocked
    private const string NsExtend = "1.3.6.1.4.1.8072.1.3.2.3.1.2.1"; // executes a command: blocked
    private const string DecoyText = "zzzqa-secret-decoy";

    private static SnmpTestAgent Synology() =>
        SnmpCollectorTests.MinimalAgent()
            .SetOid(SysObjectId, "1.3.6.1.4.1.8072.3.2.10")
            .SetInteger($"{Syno}.1.1.0", 1)
            .SetInteger($"{Syno}.1.2.0", 41)
            .SetInteger($"{Syno}.1.3.0", 2) // power supply faulty
            .SetText($"{Syno}.1.5.1.0", "zzzqa DS923+")
            .SetText($"{Syno}.1.5.2.0", "ZZZQA-NAS1")
            .SetText($"{Syno}.1.5.3.0", "DSM 7.2.1-69057")
            // disks from index 0
            .SetText($"{Syno}.2.1.1.2.0", "Disk 1").SetText($"{Syno}.2.1.1.3.0", "zzzqa HAT5300").SetInteger($"{Syno}.2.1.1.5.0", 1)
            .SetInteger($"{Syno}.2.1.1.13.0", 1)
            .SetText($"{Syno}.2.1.1.2.1", "Disk 2").SetText($"{Syno}.2.1.1.3.1", "zzzqa HAT5300").SetInteger($"{Syno}.2.1.1.5.1", 1)
            .SetInteger($"{Syno}.2.1.1.13.1", 3) // critical
            .SetText($"{Syno}.3.1.1.2.0", "Volume 1").SetInteger($"{Syno}.3.1.1.3.0", 11) // degraded
            .SetCounter64($"{Syno}.3.1.1.5.0", 7_800_000_000_000).SetCounter64($"{Syno}.3.1.1.4.0", 2_000_000_000_000)
            // HOST-RESOURCES: one volume, memory (not taken over)
            .Set($"{HrStorage}.2.1", new Lextm.SharpSnmpLib.ObjectIdentifier("1.3.6.1.2.1.25.2.1.2")).SetText($"{HrStorage}.3.1", "Physical memory")
            .SetInteger($"{HrStorage}.4.1", 1024).SetInteger($"{HrStorage}.5.1", 4_000_000).SetInteger($"{HrStorage}.6.1", 1_000_000)
            .Set($"{HrStorage}.2.31", new Lextm.SharpSnmpLib.ObjectIdentifier("1.3.6.1.2.1.25.2.1.4")).SetText($"{HrStorage}.3.31", "/volume1")
            .SetInteger($"{HrStorage}.4.31", 4096).SetInteger($"{HrStorage}.5.31", 1_000_000_000).SetInteger($"{HrStorage}.6.31", 250_000_000)
            .SetInteger($"{HrStorage}.7.1", 0)
            // decoys in blocked trees
            .SetText(HrSwRun, DecoyText)
            .SetText(NsExtend, DecoyText);

    private static async Task<(JsonObject Snmp, CollectorOutput Output)> Read(SnmpTestAgent agent)
    {
        var (ctx, output) = SnmpCollectorTests.Context(SnmpCollectorTests.V2());
        await new SnmpCollector { Port = agent.Port }.CollectAsync(ctx, Ct);
        return ((JsonObject)output.Data["snmp"]!, output);
    }

    [Fact]
    public async Task Synology_with_generic_id_is_found_by_probe_and_read()
    {
        await using var agent = Synology();
        var (snmp, _) = await Read(agent);

        Assert.Equal("storage", (string?)snmp["class"]);
        var profile = snmp["profile"]!;
        Assert.Equal(("Synology", "zzzqa DS923+", "ZZZQA-NAS1"), ((string?)profile["vendor"], (string?)profile["model"], (string?)profile["serial"]));
        var disks = profile["tables"]!.AsArray().Single(t => (string?)t!["title"] == "Drives")!;
        Assert.Equal(["0", "1"], disks["rows"]!.AsArray().Select(r => (string?)r!["index"]));
        var problems = profile["deviceProblems"]!.AsArray().Select(n => (string?)n).ToList();
        Assert.Contains("Power supply \"Error\"", problems);
        Assert.Contains(problems, p => p!.Contains("Disk 2", StringComparison.Ordinal) && p.Contains("critical", StringComparison.Ordinal));
        Assert.Contains(problems, p => p!.Contains("degraded", StringComparison.Ordinal));
        // Counter-check: the healthy disk produces no note.
        Assert.DoesNotContain(problems, p => p!.Contains("Disk 1", StringComparison.Ordinal));

        // HOST-RESOURCES: only the fixed disk, with bytes from units × size.
        var storage = snmp["storage"]!.AsArray();
        var volume = Assert.Single(storage);
        Assert.Equal(("/volume1", 4096L * 1_000_000_000, 4096L * 250_000_000),
            ((string?)volume!["description"], (long?)volume["sizeBytes"], (long?)volume["usedBytes"]));

        // Blocked trees: never queried, never taken over.
        Assert.DoesNotContain(agent.Requests, r => r.Oids.Any(o => o.StartsWith("1.3.6.1.2.1.25.4", StringComparison.Ordinal)
                                                               || o.StartsWith("1.3.6.1.4.1.8072.1.3", StringComparison.Ordinal)));
        Assert.DoesNotContain(HrSwRun, agent.Served);
        Assert.DoesNotContain(DecoyText, snmp.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Storage_gets_its_own_chapter()
    {
        await using var agent = Synology();
        var (_, output) = await Read(agent);
        var doc = DocumentBuilder.Build("ZZZ QA Customer", [output], DateTimeOffset.Now);

        var section = doc.Sections.Single(s => s.Title == "Storage systems (SNMP)");
        Assert.DoesNotContain(doc.Sections, s => s.Title == "Network devices (SNMP)");
        var device = Assert.Single(section.Subsections);
        Assert.Contains(device.Subsections, s => s.Title == "Volumes (HOST-RESOURCES)");
        Assert.Contains(device.Subsections, s => s.Title == "Vendor values");
        // What the NAS itself reports as a problem is shown as a note on the device.
        Assert.Contains("Device reports: Power supply \"Error\"", DeviceProfileTests.Text(device), StringComparison.Ordinal);

        // Counter-check: without the Synology probe it is a Linux device without a profile in the network chapter, without
        // HOST-RESOURCES.
        await using var plain = SnmpCollectorTests.MinimalAgent().SetOid(SysObjectId, "1.3.6.1.4.1.8072.3.2.10");
        var (snmp, other) = await Read(plain);
        Assert.Null(snmp["storage"]);
        Assert.DoesNotContain(plain.Requests, r => r.Oids.Any(o => o.StartsWith(HrStorage, StringComparison.Ordinal)));
        Assert.Contains(DocumentBuilder.Build("ZZZ QA Customer", [other], DateTimeOffset.Now).Sections, s => s.Title == "Network devices (SNMP)");
    }

    [Fact]
    public void Host_storage_skips_memory_and_handles_missing_units()
    {
        static Transports.Snmp.SnmpValue V(string oid, string value, string type = "Integer32") => new(oid, value, type);
        var rows = new[] { ("5", V($"{HrStorage}.3.5", "/data")), ("6", V($"{HrStorage}.3.6", "Swap")) };
        var values = new[]
        {
            V($"{HrStorage}.2.5", "1.3.6.1.2.1.25.2.1.10", "ObjectIdentifier"), V($"{HrStorage}.5.5", "100"),
            V($"{HrStorage}.2.6", "1.3.6.1.2.1.25.2.1.3", "ObjectIdentifier"),
        }.ToDictionary(v => v.Oid);
        var list = HostStorageReader.Build(rows, values);

        var one = Assert.Single(list);
        Assert.Equal("Network", (string?)one!["kind"]);
        // No invented bytes without a unit size.
        Assert.Null(one["sizeBytes"]);

        // Saturated 32-bit counter (2^31-1): no size; a value below it is calculated (counter-check).
        static JsonArray Saturated(string size)
        {
            var r = new[] { ("7", V($"{HrStorage}.3.7", "/volume1")) };
            var vals = new[]
            {
                V($"{HrStorage}.2.7", "1.3.6.1.2.1.25.2.1.4", "ObjectIdentifier"), V($"{HrStorage}.4.7", "4096"),
                V($"{HrStorage}.5.7", size), V($"{HrStorage}.6.7", "1000"),
            }.ToDictionary(v => v.Oid);
            return HostStorageReader.Build(r, vals);
        }
        Assert.Null(Saturated("2147483647")[0]!["sizeBytes"]);
        Assert.Equal(2147483646L * 4096, (long?)Saturated("2147483646")[0]!["sizeBytes"]);
    }
}
