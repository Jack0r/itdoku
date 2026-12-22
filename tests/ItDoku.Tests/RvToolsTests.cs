using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// RVTools import: made-up exports generated in the test (column names as in RVTools 4.x or older versions). Not checked
/// against a real RVTools file (see data sheet).
/// </summary>
public sealed class RvToolsTests : IDisposable
{
    private const string Server = "vc01.zzzqa.test";
    private const string Uuid = "zzzqa-0000-1111-2222-333344445555";
    private const string LicenseKey = "ZZZQA-11111-22222-33333-ABCDE";
    private static readonly DateTime Exported = new(2026, 11, 20, 10, 0, 0);
    private static readonly DateTime SnapshotTime = new(2026, 10, 1, 8, 30, 0);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-rvtools-" + Guid.NewGuid().ToString("N"));

    public RvToolsTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---------- Sample file ----------

    /// <summary>
    /// Sheets of a made-up export. <paramref name="oldNames"/>: column names of older versions ("MB", "vCenter UUID");
    /// <paramref name="withoutServer"/>: sheets without the columns "VI SDK Server"/"VI SDK UUID".
    /// </summary>
    private static List<XlsxSheet> SampleSheets(string server = Server, string uuid = Uuid, bool oldNames = false, DateTime? exported = null,
        int extraVms = 0, bool withMetaData = true, string[]? withoutServer = null)
    {
        var mib = oldNames ? "MB" : "MiB";
        var uuidCol = oldNames ? "vCenter UUID" : "VI SDK UUID";
        XlsxSheet S(string name, string[] header, params object?[][] rows) =>
            withoutServer?.Contains(name) == true
                ? new(name, header, rows.ToList())
                : new(name, [.. header, "VI SDK Server", uuidCol], rows.Select(r => (object?[])[.. r, server, uuid]).ToList());

        var vms = new List<object?[]>
        {
            new object?[] { "zzzqa-web01", "poweredOn", "False", "web01.zzzqa.test", 2, 4096, 20480, "10.0.0.51", "ZZZ QA Note: web server", "DC-QA", "CL-QA", "esx01.zzzqa.test",
                "Microsoft Windows Server 2022 (64-bit)", "Microsoft Windows Server 2022 (64-bit)", "vmx-19", "vm-uuid-1" },
            new object?[] { "zzzqa-db01", "poweredOn", false, "db01.zzzqa.test", 4, 16384, 102400, "10.0.0.52", null, "DC-QA", "CL-QA", "esx01.zzzqa.test",
                "Microsoft Windows Server 2019 (64-bit)", null, "vmx-17", "vm-uuid-2" },
            new object?[] { "zzzqa-template", "poweredOff", true, null, 2, 2048, 10240, null, null, "DC-QA", "CL-QA", "esx01.zzzqa.test",
                "Other Linux (64-bit)", null, "vmx-19", "vm-uuid-3" },
        };
        for (var i = 0; i < extraVms; i++)
            vms.Add(["zzzqa-extra" + i, "poweredOff", false, null, 1, 1024, 1, null, null, "DC-QA", "CL-QA", "esx01.zzzqa.test", null, null, "vmx-19", "vm-uuid-x" + i]);

        var sheets = new List<XlsxSheet>
        {
            S("vSource", ["Name", "API type", "API version", "Version", "Build", "Fullname"],
                [server, "VirtualCenter", "8.0.2.0", "8.0.2", "22385739", "VMware vCenter Server 8.0.2 build-22385739"]),
            S("vInfo", ["VM", "Powerstate", "Template", "DNS Name", "CPUs", "Memory", $"In Use {mib}", "Primary IP Address", "Annotation", "Datacenter",
                    "Cluster", "Host", "OS according to the configuration file", "OS according to the VMware Tools", "HW version", "VM UUID"],
                [.. vms]),
            S("vTools", ["VM", "Tools", "Tools Version", "Upgradeable", "VM UUID"],
                ["zzzqa-web01", "toolsOk", "12352", "No", "vm-uuid-1"],
                ["zzzqa-db01", "toolsNotInstalled", "0", "No", "vm-uuid-2"]),
            S("vNetwork", ["VM", "NIC label", "Adapter", "Network", "Connected", "Mac Address", "IPv4 Address", "VM UUID"],
                ["zzzqa-web01", "Network adapter 1", "Vmxnet3", "VM-LAN", "True", "00:50:56:00:00:01", "10.0.0.51, 10.0.1.51", "vm-uuid-1"]),
            S("vSnapshot", ["VM", "Name", "Description", "Date / time", "Quiesced", "State", "VM UUID"],
                ["zzzqa-db01", "ZZZ QA before update", "ZZZ QA Description", SnapshotTime, "False", "poweredOn", "vm-uuid-2"]),
            S("vHost", ["Host", "Datacenter", "Cluster", "in Maintenance Mode", "CPU Model", "Speed", "# CPU", "# Cores", "# Memory", "ESX Version",
                    "Vendor", "Model", "Serial number", "Service tag", "Boot time"],
                ["esx01.zzzqa.test", "DC-QA", "CL-QA", "False", "Intel(R) Xeon(R) Gold 6338", 2000, 2, 64, 524288, "VMware ESXi 8.0.2 build-22380479",
                    "ZZZ QA Vendor", "QA-Server 1", "ZZZQASN1", "ZZZQAST1", new DateTime(2026, 9, 1, 6, 0, 0)]),
            S("vCluster", ["Name", "OverallStatus", "NumHosts", "numEffectiveHosts", "HA enabled", "DRS enabled", "DRS default VM behavior"],
                ["CL-QA", "green", 1, 1, "False", "True", "fullyAutomated"]),
            S("vDatastore", ["Name", "Accessible", "Type", $"Capacity {mib}", $"Free {mib}", "# Hosts", "Hosts"],
                ["DS-QA-01", "True", "VMFS", 1048576, 52428, 1, "esx01.zzzqa.test"]),
            S("vSwitch", ["Host", "Switch", "MTU"], ["esx01.zzzqa.test", "vSwitch0", 1500]),
            S("vPort", ["Host", "Port Group", "Switch", "VLAN"],
                ["esx01.zzzqa.test", "VM-LAN", "vSwitch0", 10], ["esx01.zzzqa.test", "Management Network", "vSwitch0", 0]),
            S("vNIC", ["Host", "Network Device", "Driver", "Speed", "MAC", "Switch"], ["esx01.zzzqa.test", "vmnic0", "ixgben", 10000, "00:50:56:00:00:10", "vSwitch0"]),
            S("vSC_VMK", ["Host", "Port Group", "Device", "IP Address", "Subnet mask", "DHCP", "MTU"],
                ["esx01.zzzqa.test", "Management Network", "vmk0", "10.0.0.11", "255.255.255.0", "False", 1500]),
            S("vLicense", ["Name", "Key", "Total", "Used", "Cost Unit", "Expiration Date"],
                ["ZZZ QA vSphere Standard", LicenseKey, 4, 2, "cpuPackage", new DateTime(2026, 1, 1)]),
        };
        if (withMetaData)
            sheets.Insert(1, new XlsxSheet("vMetaData", ["RVTools major version", "RVTools version", "xlsx creation datetime", "Server"],
                [["4", "4.6.1.1", exported ?? Exported, server]]));
        return sheets;
    }

    /// <summary>Document property "created" of the sample files (UTC); applies when vMetaData is missing.</summary>
    private static readonly DateTime CreatedUtc = new(2026, 11, 20, 9, 0, 0, DateTimeKind.Utc);

    private string Write(string fileName, List<XlsxSheet> sheets, string? danglingSheet = null)
    {
        var path = Path.Combine(_dir, fileName);
        XlsxBuilder.Write(path, CreatedUtc, [.. sheets], danglingSheet);
        return path;
    }

    private string Sample(string fileName = "rvtools.xlsx", string server = Server, string uuid = Uuid, bool oldNames = false,
        DateTime? exported = null, int extraVms = 0) =>
        Write(fileName, SampleSheets(server, uuid, oldNames, exported, extraVms));

    private static JsonNode Vs(CollectorOutput o) => o.Data["vsphere"]!;
    private static JsonNode Find(JsonNode vs, string list, string name) =>
        vs[list]!.AsArray().Single(x => x?["name"]?.GetValue<string>() == name)!;
    private static List<string> Names(JsonNode vs, string list) => vs[list]!.AsArray().Select(x => x!["name"]!.GetValue<string>()).ToList();

    // ---------- Reading ----------

    [Fact]
    public void Export_is_mapped_like_the_live_reading()
    {
        var output = Assert.Single(RvToolsImport.Read(Sample(), Ct));

        Assert.Equal("rvtools", output.Collector);
        Assert.Equal(Server, output.Target);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(new DateTimeOffset(Exported), output.CollectedAt);
        var vs = Vs(output);
        Assert.Equal(Uuid, vs["about"]!["instanceUuid"]!.GetValue<string>());
        Assert.Equal("VirtualCenter", vs["about"]!["apiType"]!.GetValue<string>());
        Assert.Equal("VMware vCenter Server 8.0.2 build-22385739", vs["about"]!["fullName"]!.GetValue<string>());
        Assert.Equal("rvtools.xlsx", vs["source"]!["file"]!.GetValue<string>());
        Assert.Equal("4.6.1.1", vs["source"]!["rvtoolsVersion"]!.GetValue<string>());

        var web = Find(vs, "vms", "zzzqa-web01");
        Assert.Equal("poweredOn", web["powerState"]!.GetValue<string>());
        Assert.False(web["template"]!.GetValue<bool>());
        Assert.Equal(4096, web["memoryMb"]!.GetValue<long>());
        Assert.Equal(20480L * 1024 * 1024, web["committedBytes"]!.GetValue<long>());
        Assert.Equal("toolsOk", web["toolsStatus"]!.GetValue<string>());
        Assert.Equal("ZZZ QA Note: web server", web["annotation"]!.GetValue<string>());
        Assert.Equal(["10.0.0.51", "10.0.1.51"], web["ips"]!.AsArray().Select(i => i!.GetValue<string>()));
        Assert.Equal("VM-LAN", web["nics"]![0]!["network"]!.GetValue<string>());
        // Boolean cell instead of text: read the same.
        Assert.True(Find(vs, "vms", "zzzqa-template")["template"]!.GetValue<bool>());
        // Linked via the VM's UUID, not via the row.
        var db = Find(vs, "vms", "zzzqa-db01");
        Assert.Equal("toolsNotInstalled", db["toolsStatus"]!.GetValue<string>());
        var snapshot = db["snapshots"]![0]!;
        Assert.Equal("ZZZ QA before update", snapshot["name"]!.GetValue<string>());
        Assert.Equal(new DateTimeOffset(SnapshotTime), DateTimeOffset.Parse(snapshot["created"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture));

        var host = Find(vs, "hosts", "esx01.zzzqa.test");
        Assert.Equal("8.0.2", host["version"]!.GetValue<string>());
        Assert.Equal("22380479", host["build"]!.GetValue<string>());
        Assert.Equal(524288L * 1024 * 1024, host["memoryBytes"]!.GetValue<long>());
        Assert.Equal("ZZZQAST1", host["serviceTag"]!.GetValue<string>());
        Assert.Null(host["connectionState"]);
        Assert.Equal("vmk0", host["vmkernel"]![0]!["device"]!.GetValue<string>());
        var vswitch = host["vswitches"]![0]!;
        Assert.Equal(["VM-LAN", "Management Network"], vswitch["portgroups"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.Equal(["vmnic0"], vswitch["uplinks"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.False(Find(vs, "clusters", "CL-QA")["ha"]!.GetValue<bool>());
        Assert.Equal(["esx01.zzzqa.test"], Find(vs, "clusters", "CL-QA")["hosts"]!.AsArray().Select(h => h!.GetValue<string>()));
        Assert.Equal(52428L * 1024 * 1024, Find(vs, "datastores", "DS-QA-01")["freeBytes"]!.GetValue<long>());
        Assert.Equal("10", Find(vs, "networks", "VM-LAN")["vlan"]!.GetValue<string>());
        Assert.Equal("no VLAN", Find(vs, "networks", "Management Network")["vlan"]!.GetValue<string>());
        Assert.Equal(["DC-QA"], vs["datacenters"]!.AsArray().Select(d => d!["name"]!.GetValue<string>()));
    }

    [Fact]
    public void License_key_is_masked_and_never_stored()
    {
        var path = Sample();
        var output = Assert.Single(RvToolsImport.Read(path, Ct));

        var license = Vs(output)["licenses"]![0]!;
        Assert.Equal("…ABCDE", license["keyEnd"]!.GetValue<string>());
        var json = JsonSerializer.Serialize(output, RunStore.Json);
        Assert.DoesNotContain("ZZZQA-11111", json, StringComparison.Ordinal);
        // Counter-check: the key really is in the file (otherwise the test would prove nothing).
        using var xlsx = XlsxSheets.Open(path);
        var table = xlsx.Read("vLicense", ["Key"], Ct)!;
        Assert.Equal(LicenseKey, table.Get(table.Rows[0], "Key"));
    }

    [Fact]
    public void Only_requested_columns_are_kept()
    {
        // Sparse: one cell far to the right per row. Only the requested column is kept (no padding up to it).
        var path = Write("sparse.xlsx",
        [
            new("vInfo", ["VM", "Secret"], [[ "zzzqa-a", new At(1999, "ZZZ QA far right") ], [ "zzzqa-b", new At(5000, "ZZZ QA beyond the limit") ]]),
        ]);
        using var xlsx = XlsxSheets.Open(path);

        var table = xlsx.Read("vInfo", ["VM"], Ct)!;

        Assert.Equal(1, table.Width);
        Assert.All(table.Rows, r => Assert.Single(r));
        Assert.Equal(["zzzqa-a", "zzzqa-b"], table.Rows.Select(r => table.Get(r, "VM")));
        // A column that was not requested is a programming error, not a silent "empty".
        Assert.Throws<InvalidOperationException>(() => table.Get(table.Rows[0], "Secret"));
        // Counter-check: if requested, it is read.
        var both = xlsx.Read("vInfo", ["VM", "Secret"], Ct)!;
        Assert.Equal(2, both.Width);
        Assert.Null(both.Get(both.Rows[0], "Secret"));
    }

    [Fact]
    public void Inline_text_and_cells_without_references_are_read()
    {
        var path = Write("inline.xlsx",
        [
            new("vInfo", ["VM", "Powerstate", "CPUs"], [[new Inline("zzzqa-inline"), "poweredOn", 2]], NoReferences: true),
            new("vSource", ["Name"], []),
        ]);

        var vm = Find(Vs(Assert.Single(RvToolsImport.Read(path, Ct))), "vms", "zzzqa-inline");

        Assert.Equal("poweredOn", vm["powerState"]!.GetValue<string>());
        Assert.Equal(2, vm["vcpu"]!.GetValue<long>());
    }

    [Fact]
    public void Older_column_names_are_understood()
    {
        var output = Assert.Single(RvToolsImport.Read(Sample(oldNames: true), Ct));

        var vs = Vs(output);
        Assert.Equal(Uuid, vs["about"]!["instanceUuid"]!.GetValue<string>());
        Assert.Equal(20480L * 1024 * 1024, Find(vs, "vms", "zzzqa-web01")["committedBytes"]!.GetValue<long>());
        Assert.Equal(1048576L * 1024 * 1024, Find(vs, "datastores", "DS-QA-01")["capacityBytes"]!.GetValue<long>());
    }

    /// <summary>Merged file: the rows of several exports on the same sheets.</summary>
    private static List<XlsxSheet> Merge(params List<XlsxSheet>[] exports) =>
        exports[0].Select(s => s with { Rows = exports.SelectMany(e => e.Single(x => x.Name == s.Name).Rows).ToList() }).ToList();

    [Fact]
    public void Merged_export_yields_one_result_per_vcenter()
    {
        var merged = Write("merged.xlsx", Merge(SampleSheets(), SampleSheets(server: "vc02.zzzqa.test", uuid: "zzzqa-uuid-2")));

        var outputs = RvToolsImport.Read(merged, Ct);

        Assert.Equal([Server, "vc02.zzzqa.test"], outputs.Select(o => o.Target));
        Assert.All(outputs, o => Assert.Equal(3, Vs(o)["vms"]!.AsArray().Count));
        Assert.All(outputs, o => Assert.Equal(CollectStatus.Ok, o.Status));
        Assert.Equal("zzzqa-uuid-2", Vs(outputs[1])["about"]!["instanceUuid"]!.GetValue<string>());
    }

    [Fact]
    public void Sheets_without_server_column_count_for_a_single_vcenter_only()
    {
        // One vCenter: sheets without "VI SDK Server" belong to it.
        var single = Assert.Single(RvToolsImport.Read(Write("single.xlsx", SampleSheets(withoutServer: ["vLicense", "vSource"])), Ct));
        Assert.Equal(CollectStatus.Ok, single.Status);
        Assert.Equal("…ABCDE", Vs(single)["licenses"]![0]!["keyEnd"]!.GetValue<string>());
        Assert.Equal("8.0.2", Vs(single)["about"]!["version"]!.GetValue<string>());

        // Several: cannot be assigned, and that is reported instead of silently discarded.
        var merged = Merge(SampleSheets(withoutServer: ["vLicense"]), SampleSheets(server: "vc02.zzzqa.test", uuid: "zzzqa-uuid-2", withoutServer: ["vLicense"]));
        var outputs = RvToolsImport.Read(Write("two.xlsx", merged), Ct);
        Assert.Equal(2, outputs.Count);
        Assert.All(outputs, o =>
        {
            Assert.Equal(CollectStatus.Partial, o.Status);
            Assert.Contains(o.Warnings, w => w.Contains("Sheet vLicense: 2 rows", StringComparison.Ordinal));
            Assert.Empty(Vs(o)["licenses"]!.AsArray());
        });
    }

    [Fact]
    public void Child_rows_without_uuid_are_linked_by_unique_name_only()
    {
        var sheets = SampleSheets();
        // Snapshots without a UUID column (older version) and a second VM named zzzqa-web01 in another datacenter.
        sheets[sheets.FindIndex(s => s.Name == "vSnapshot")] = new("vSnapshot", ["VM", "Name", "Date / time"],
            [["zzzqa-db01", "ZZZ QA without UUID", SnapshotTime], ["zzzqa-web01", "ZZZ QA ambiguous", SnapshotTime]]);
        var vInfo = sheets.Single(s => s.Name == "vInfo");
        vInfo.Rows.Add([.. vInfo.Rows[0].Take(15), "vm-uuid-twin", Server, Uuid]);

        var vs = Vs(Assert.Single(RvToolsImport.Read(Write("linked.xlsx", sheets), Ct)));

        // Unique name: linked (counter-check for the one below).
        Assert.Equal("ZZZ QA without UUID", Find(vs, "vms", "zzzqa-db01")["snapshots"]![0]!["name"]!.GetValue<string>());
        // Ambiguous name: assigned to neither of the two VMs with the same name.
        var twins = vs["vms"]!.AsArray().Where(v => v!["name"]!.GetValue<string>() == "zzzqa-web01").ToList();
        Assert.Equal(2, twins.Count);
        Assert.All(twins, t => Assert.Empty(t!["snapshots"]!.AsArray()));
        // Rows linked via the UUID remain unambiguous.
        Assert.Single(twins, t => t!["toolsStatus"]?.GetValue<string>() == "toolsOk");
    }

    [Fact]
    public void Foreign_or_broken_files_are_rejected()
    {
        // Valid xlsx, but not an RVTools export.
        var other = Write("foreign.xlsx", [new("Sheet1", ["Name"], [["ZZZ QA"]])]);
        var ex = Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(other, Ct));
        Assert.Contains("not an RVTools export", ex.Message, StringComparison.Ordinal);

        // Not an Excel file.
        var text = Path.Combine(_dir, "broken.xlsx");
        File.WriteAllText(text, "ZZZ QA not a zip");
        Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(text, Ct));

        // Sheet reference pointing nowhere (crafted): cleanly rejected, no ArgumentOutOfRangeException.
        var dangling = Write("dangling.xlsx", [new("vSource", ["Name"], [["ZZZ QA"]])], danglingSheet: "vInfo");
        Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(dangling, Ct));

        // DTD in the sheet (entity attacks): rejected, not resolved.
        var dtd = Sample("dtd.xlsx");
        XlsxBuilder.Patch(dtd, XlsxBuilder.SheetEntry(dtd, "vInfo"),
            xml => xml.Replace("<x:worksheet", "<!DOCTYPE x [<!ENTITY e \"ZZZ QA\">]><x:worksheet", StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(dtd, Ct));

        // Counter-check: the sample file is accepted.
        Assert.Single(RvToolsImport.Read(Sample(), Ct));
    }

    [Fact]
    public void Oversized_parts_are_rejected_before_they_are_read()
    {
        var path = Sample(extraVms: 300);
        long vInfoBytes;
        using (var zip = ZipFile.OpenRead(path)) vInfoBytes = zip.GetEntry(XlsxBuilder.SheetEntry(path, "vInfo"))!.Length;

        // Limit below the size of the sheet: the pre-check (up to 4 bytes per character) lets it through, the SDK rejects it
        // while reading.
        var ex = Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(path, maxCharactersInPart: vInfoBytes / 2, maxRows: 1000, Ct));
        Assert.Contains("rvtools.xlsx, sheet vInfo: not readable", ex.Message, StringComparison.Ordinal);
        // Far below: already the pre-check in the archive, before anything is unpacked.
        var early = Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(path, maxCharactersInPart: vInfoBytes / 8, maxRows: 1000, Ct));
        Assert.Contains("too large when unpacked", early.Message, StringComparison.Ordinal);
        // Counter-check: readable with a sufficient limit.
        Assert.Equal(303, Vs(Assert.Single(RvToolsImport.Read(path, maxCharactersInPart: vInfoBytes, maxRows: 1000, Ct)))["vms"]!.AsArray().Count);
    }

    [Fact]
    public void Oversized_side_parts_are_rejected_by_the_archive_check()
    {
        // The package reads properties and relationships without a character limit: rejected above 10 MB unpacked.
        var path = Sample("gross.xlsx");
        XlsxBuilder.Add(path, "docProps/zzzqa.xml", new string(' ', 11 * 1024 * 1024));
        var ex = Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(path, Ct));
        Assert.Contains("docProps/zzzqa.xml", ex.Message, StringComparison.Ordinal);

        // Counter-check: just below is accepted.
        var ok = Sample("small.xlsx");
        XlsxBuilder.Add(ok, "docProps/zzzqa.xml", new string(' ', 9 * 1024 * 1024));
        Assert.Single(RvToolsImport.Read(ok, Ct));
    }

    [Fact]
    public void Too_many_rows_are_cut_with_a_warning()
    {
        var path = Sample(extraVms: 5);

        var output = Assert.Single(RvToolsImport.Read(path, XlsxSheets.DefaultMaxCharactersInPart, maxRows: 4, Ct));

        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.Contains("vInfo", StringComparison.Ordinal));
        Assert.True(Vs(output)["truncated"]!.GetValue<bool>());
        Assert.Equal(4, Vs(output)["vms"]!.AsArray().Count);
        // Counter-check: exactly as many rows as allowed is not a truncation; without a limit all eight VMs.
        Assert.Empty(Assert.Single(RvToolsImport.Read(Sample("exact.xlsx", extraVms: 1), XlsxSheets.DefaultMaxCharactersInPart, maxRows: 4, Ct)).Warnings);
        var full = Assert.Single(RvToolsImport.Read(path, Ct));
        Assert.Equal(8, Vs(full)["vms"]!.AsArray().Count);
        Assert.Empty(full.Warnings);
    }

    [Fact]
    public void Too_many_vcenters_in_one_file_are_refused()
    {
        var exports = Enumerable.Range(0, RvToolsImport.MaxServers + 1).Select(i => SampleSheets(server: $"vc{i}.zzzqa.test", uuid: $"zzzqa-{i}")).ToArray();

        var ex = Assert.Throws<InvalidDataException>(() => RvToolsImport.Read(Write("many.xlsx", Merge(exports)), Ct));
        Assert.Contains("more than 50 vCenter", ex.Message, StringComparison.Ordinal);
        // Counter-check: accepted at the limit.
        Assert.Equal(RvToolsImport.MaxServers, RvToolsImport.Read(Write("limit.xlsx", Merge(exports[1..])), Ct).Count);
    }

    [Fact]
    public void Import_can_be_cancelled()
    {
        var path = Sample();
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(() => RvToolsImport.Read(path, cancelled.Token));
        // Counter-check: read without cancellation.
        Assert.Single(RvToolsImport.Read(path, Ct));
    }

    [Fact]
    public void Export_time_falls_back_to_the_document_properties()
    {
        var output = Assert.Single(RvToolsImport.Read(Write("no-meta.xlsx", SampleSheets(withMetaData: false)), Ct));

        Assert.Equal(new DateTimeOffset(CreatedUtc), output.CollectedAt);
        Assert.Null(Vs(output)["source"]!["rvtoolsVersion"]);
    }

    [Theory]
    [InlineData("A1", 0)]
    [InlineData("Z9", 25)]
    [InlineData("AA10", 26)]
    [InlineData("XFD1", 16383)]
    [InlineData("1A", null)]
    [InlineData("ABCD1", null)]
    public void Column_letters_are_converted(string reference, int? expected) => Assert.Equal(expected, XlsxSheets.ColumnIndex(reference));

    [Theory]
    // Day ≤ 12: a dot means German (5 June), never American (6 May).
    [InlineData("05.06.2026 10:30", "2026-06-05 10:30")]
    [InlineData("20.11.2026 10:30", "2026-11-20 10:30")]
    [InlineData("5.6.2026", "2026-06-05 00:00")]
    // Slash with the year at the end: American (month first), as RVTools writes it.
    [InlineData("6/5/2026 10:30:00", "2026-06-05 10:30")]
    [InlineData("11/20/2026 10:30:00 AM", "2026-11-20 10:30")]
    [InlineData("2026/11/20 10:30:00", "2026-11-20 10:30")]
    [InlineData("2026-06-05T10:30:00", "2026-06-05 10:30")]
    [InlineData("46285.4375", "2026-09-20 10:30")]
    [InlineData("Never", null)]
    [InlineData("13/20/2026", null)]
    [InlineData("", null)]
    [InlineData("2958465", null)]
    public void Dates_are_read_only_when_unambiguous(string text, string? expected) =>
        Assert.Equal(expected, RvToolsImport.ParseDate(text)?.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture));

    // ---------- Document ----------

    private static CollectorOutput Live(string target, string? hostName, string? uuid)
    {
        var o = new CollectorOutput { Collector = "vcenter", Target = target, HostName = hostName, Category = CollectorCategory.Virtualization };
        o.Data["vsphere"] = new JsonObject
        {
            ["about"] = new JsonObject { ["apiType"] = "VirtualCenter", ["instanceUuid"] = uuid },
            ["hosts"] = new JsonArray(),
            ["vms"] = new JsonArray(new JsonObject { ["name"] = "zzzqa-live-vm" }),
        };
        return o;
    }

    private static List<string> DocTexts(params CollectorOutput[] outputs) =>
        WindowsDetailsTests.Texts(DocumentBuilder.Build("ZZZ QA Customer", outputs, new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero))
            .Sections.Single(s => s.Title == "Virtualization (VMware vSphere)")).ToList();

    [Fact]
    public void Document_shows_the_export_with_its_date()
    {
        var texts = DocTexts(Assert.Single(RvToolsImport.Read(Sample(), Ct)));

        Assert.Contains("Read: 1 environment from an RVTools export.", texts);
        Assert.Contains(texts, t => t.StartsWith($"{Server} (RVTools export dated 2026-11-20)", StringComparison.Ordinal));
        Assert.Contains("Export date", texts);
        Assert.Contains("RVTools export rvtools.xlsx (RVTools 4.6.1.1)", texts);
        Assert.Contains("zzzqa-web01", texts);
        Assert.Contains("ZZZ QA before update", texts);
        // Age relative to the export's date (1 October to 20 November), not to the document's day.
        Assert.Contains("50 days", texts);
        Assert.Contains("…ABCDE", texts);
        // The same notes as live: HA off, Tools missing, datastore nearly full, license expired.
        var note = texts.Single(t => t.StartsWith("Notable:", StringComparison.Ordinal));
        Assert.Contains("HA disabled in cluster CL-QA", note, StringComparison.Ordinal);
        Assert.Contains("VMware Tools missing or not running: zzzqa-db01", note, StringComparison.Ordinal);
        Assert.Contains("DS-QA-01: less than 10% free", note, StringComparison.Ordinal);
        Assert.Contains("expired on 2026-01-01", note, StringComparison.Ordinal);
    }

    [Fact]
    public void Failed_export_is_named_in_the_document()
    {
        var failed = new CollectorOutput { Collector = "rvtools", Target = "broken.xlsx", Category = CollectorCategory.Virtualization, Status = CollectStatus.Failed };
        failed.Errors.Add("ZZZ QA not a readable Excel file");

        var texts = DocTexts(failed);

        Assert.Contains("Virtualization could not be taken from any RVTools export.", texts);
        Assert.Contains("ZZZ QA not a readable Excel file", texts);
        // Counter-check: with a failed live attempt, both are named.
        var live = new CollectorOutput { Collector = "vcenter", Target = "10.0.0.10", Category = CollectorCategory.Virtualization, Status = CollectStatus.Failed };
        Assert.Contains("Virtualization could not be read from any vCenter or ESXi host and not be taken from any RVTools export.",
            DocTexts(failed, live));
    }

    [Fact]
    public void Live_reading_replaces_the_export_of_the_same_vcenter()
    {
        var export = Assert.Single(RvToolsImport.Read(Sample(), Ct));

        // Same UUID, different address: the same environment.
        var texts = DocTexts(Live("10.0.0.10", null, Uuid), export);
        Assert.Contains("Read: 1 vCenter.", texts);
        Assert.Contains($"The RVTools export of {Server} (rvtools.xlsx) was not imported, because the same environment was read live.", texts);
        Assert.DoesNotContain("zzzqa-web01", texts);
        Assert.Contains("zzzqa-live-vm", texts);

        // Without a UUID: via the name (short name against full name).
        Assert.DoesNotContain("zzzqa-web01", DocTexts(Live("10.0.0.10", "vc01", null), export));

        // Counter-check: different vCenter (different UUID, same short name in another domain) – both appear.
        var both = DocTexts(Live("10.0.0.10", "vc01.other.test", "zzzqa-other-uuid"), export);
        Assert.Contains("Read: 1 vCenter, 1 environment from an RVTools export.", both);
        Assert.Contains("zzzqa-web01", both);
        Assert.Contains("zzzqa-live-vm", both);
        Assert.Contains("Read: 1 vCenter, 1 environment from an RVTools export.", DocTexts(Live("10.0.0.10", "vc01.other.test", null), export));
    }

    [Fact]
    public void Of_two_exports_of_the_same_vcenter_the_newer_counts()
    {
        // The same vCenter, exported once via the address and once via the name (same UUID).
        var older = Assert.Single(RvToolsImport.Read(Sample("old.xlsx", server: "10.0.0.10", exported: Exported.AddDays(-30)), Ct));
        var newer = Assert.Single(RvToolsImport.Read(Sample("new.xlsx"), Ct));

        var texts = DocTexts(older, newer);

        Assert.Contains("Read: 1 environment from an RVTools export.", texts);
        Assert.Contains("The RVTools export of 10.0.0.10 (old.xlsx) was not imported, because there is a newer export of the same environment (new.xlsx).", texts);
        // Counter-check: different UUIDs – two environments.
        var otherVcenter = Assert.Single(RvToolsImport.Read(Sample("other.xlsx", server: "10.0.0.10", uuid: "zzzqa-other-uuid"), Ct));
        Assert.Contains("Read: 2 environments from RVTools exports.", DocTexts(otherVcenter, newer));
    }

    [Theory]
    [InlineData("web01", "web01.zzzqa.test", true)]
    [InlineData("WEB01.zzzqa.test", "web01.zzzqa.test.", true)]
    [InlineData("web01.a.test", "web01.b.test", false)]
    [InlineData("10.0.0.5", "10", false)]
    [InlineData("10.0.0.5", "10.0.0.5", true)]
    [InlineData("", "", false)]
    public void Host_names_match_only_when_unambiguous(string a, string b, bool same) =>
        Assert.Equal(same, DocumentBuilder.SameHostName(a, b));

    // ---------- Run ----------

    private ProjectDefinition Project(params string[] files) => new()
    {
        Customer = "ZZZ QA Customer",
        OutputDirectory = Path.Combine(_dir, "Output"),
        RvToolsFiles = [.. files],
    };

    [Fact]
    public void Import_only_needs_no_range_or_target()
    {
        Assert.Empty(RunPlanning.Validate(Project(Sample()), []));
        // Counter-check: without export, range and target there is no valid run.
        Assert.NotEmpty(RunPlanning.Validate(Project(), []));
        // And an export does not permit foreign targets without a range.
        Assert.NotEmpty(RunPlanning.Validate(Project(Sample()), ["10.0.0.5"]));
        Assert.Contains(RunPlanning.Validate(Project(Path.Combine(_dir, "missing.xlsx")), []), e => e.Contains("not found", StringComparison.Ordinal));
        Assert.Contains(RunPlanning.Validate(Project(Path.Combine(_dir, "export.csv")), []), e => e.Contains(".xlsx", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(@"\\fileserver.zzzqa.test\share\rvtools.xlsx")]
    [InlineData("//fileserver.zzzqa.test/share/rvtools.xlsx")]
    [InlineData(@"\\?\UNC\fileserver.zzzqa.test\share\rvtools.xlsx")]
    public void Network_paths_are_refused_before_they_are_touched(string path)
    {
        Assert.True(RunPlanning.IsNetworkPath(path));
        Assert.Contains(RunPlanning.Validate(Project(path), []), e => e.Contains("on the network", StringComparison.Ordinal));
        // Counter-check: a local file is not a network path.
        Assert.False(RunPlanning.IsNetworkPath(Sample()));
    }

    [Fact]
    public async Task Run_imports_into_the_raw_data_without_connections()
    {
        var older = Sample("old.xlsx", exported: Exported.AddDays(-30));
        var newer = Sample("new.xlsx");
        var broken = Path.Combine(_dir, "broken.xlsx");
        File.WriteAllText(broken, "ZZZ QA not a zip");
        var dangling = Write("dangling.xlsx", [new("vSource", ["Name"], [["ZZZ QA"]])], danglingSheet: "vInfo");
        var project = Project(older, broken, dangling, newer);
        Assert.Empty(RunPlanning.Validate(project, []));
        var events = new List<RunEvent>();
        IReadOnlyList<CollectorOutput> outputs;
        string runDir;
        using (var session = new RunSession(project, new SyncProgress<RunEvent>(events.Add)))
        {
            outputs = await session.CollectAsync([], [], Ct);
            runDir = session.Store.Directory;
        }

        // Broken files do not stop the run: the file named after them is still taken over.
        Assert.Equal(3, outputs.Count);
        var ok = outputs.Single(o => o.Status == CollectStatus.Ok);
        Assert.Equal("new.xlsx", Vs(ok)["source"]!["file"]!.GetValue<string>());
        Assert.Contains(outputs, o => o.Status == CollectStatus.Failed && o.Target == "broken.xlsx");
        Assert.Contains(outputs, o => o.Status == CollectStatus.Failed && o.Target == "dangling.xlsx");
        Assert.Contains(events, e => e.Message.Contains("replaces an older export", StringComparison.Ordinal));
        // Raw data: "report --run" finds the import again.
        var raw = RunStore.ReadRaw(runDir);
        Assert.Contains(raw, o => o.Collector == "rvtools" && o.Target == Server && Vs(o)["source"]!["file"]!.GetValue<string>() == "new.xlsx");
        var everything = string.Concat(Directory.GetFiles(runDir, "*", SearchOption.AllDirectories).Select(File.ReadAllText));
        Assert.DoesNotContain(LicenseKey, everything, StringComparison.Ordinal);
        // No full paths of the exports (user name of the jump host) in the run folder, only file names.
        // (The chosen output folder is deliberately stored in project.json.)
        foreach (var file in project.RvToolsFiles)
        {
            Assert.DoesNotContain(file.Replace(@"\", @"\\", StringComparison.Ordinal), everything, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(file, everything, StringComparison.OrdinalIgnoreCase);
        }
        // Counter-check: the output folder (under the same directory) can be found as a full path – so the search works.
        Assert.Contains(project.OutputDirectory.Replace(@"\", @"\\", StringComparison.Ordinal), everything, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("new.xlsx", File.ReadAllText(Path.Combine(runDir, "project.json")), StringComparison.Ordinal);
        // No connection: the audit log is empty.
        Assert.Equal("", File.ReadAllText(Path.Combine(runDir, "audit.jsonl")).Trim());
        // Nothing was written next to the source files.
        Assert.Equal(["broken.xlsx", "dangling.xlsx", "new.xlsx", "old.xlsx"], Directory.GetFiles(_dir).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }
}
