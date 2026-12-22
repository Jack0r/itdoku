using System.Text.Json;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// The platforms chosen per device in the wizard go to the run and are in its project.json; the caller's project remains
/// unchanged (it belongs to the wizard, the run runs on another thread).
/// </summary>
public sealed class RunSessionDevicesTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-devices-" + Guid.NewGuid().ToString("N"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public RunSessionDevicesTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private ProjectDefinition Project() => new()
    {
        Customer = "ZZZ QA Customer",
        OutputDirectory = Path.Combine(_dir, "Output"),
        NetworkDevices = [new NetworkDeviceEntry("192.0.2.1", "fortigate")],
    };

    private static List<NetworkDeviceEntry> Devices(string projectJson) =>
        JsonDocument.Parse(projectJson).RootElement.EnumerateObject()
            .Single(p => p.Name.Equals("NetworkDevices", StringComparison.OrdinalIgnoreCase)).Value
            .EnumerateArray()
            .Select(e => new NetworkDeviceEntry(Prop(e, "Address"), Prop(e, "Platform")))
            .ToList();

    private static string Prop(JsonElement e, string name) =>
        e.EnumerateObject().Single(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value.GetString()!;

    // Without targets and with both addresses deselected: the run opens no connection.
    private static readonly string[] Deselected = ["192.0.2.1", "192.0.2.2"];

    [Fact]
    public async Task Deselected_addresses_are_kept_for_the_run_comparison()
    {
        // The wizard passes only the chosen targets; the deselected ones are also stored in the run folder so that the run
        // comparison does not report them as "no longer found".
        using (var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { })))
        {
            await session.CollectAsync([], [], Ct, Deselected);
            session.Store.WriteJson("run.json", new RunInfo("ZZZ QA Customer", DateTimeOffset.Now));
            Assert.Equal(Deselected, DeselectedTargets.Read(session.Store.Directory));
            var data = ItDoku.Report.Compare.CompareWriter.Load(session.Store.Directory);
            Assert.All(Deselected, a => Assert.Single(data.Targets, t => t.Address == a && t.Excluded));
        }
        // Counter-check (command line, nothing deselected): no file, no deselected targets.
        using (var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { })))
        {
            await session.CollectAsync([], [], Ct);
            Assert.False(File.Exists(Path.Combine(session.Store.Directory, DeselectedTargets.FileName)));
            Assert.Empty(DeselectedTargets.Read(session.Store.Directory));
        }
    }

    [Fact]
    public async Task Deselected_devices_keep_their_search_facts_in_targets_json_marked_as_excluded()
    {
        using var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { }));
        // Found by discovery (reproduced without a network): 192.0.2.1 with name, 192.0.2.2 deselected but known only as an
        // address.
        var found = new Target { Address = "192.0.2.1", HostName = "zzzqa-fw.example.test", Kind = TargetKind.NetworkDevice, OpenPorts = [443] };
        found.Fingerprints[TargetFacts.Mac] = "00:00:5E:00:53:01";
        found.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-FW";
        found.Fingerprints["tls.subject"] = "CN=zzzqa-fw.example.test";
        session.Discovered = [found];
        await session.CollectAsync([], [], Ct, [" 192.0.2.1 ", "192.0.2.2", "192.0.2.2", "192.0.2.2 "]);
        session.Store.WriteJson("run.json", new RunInfo("ZZZ QA Customer", DateTimeOffset.Now));

        var targets = RunStore.ReadTargets(session.Store.Directory);
        Assert.Equal(["192.0.2.1", "192.0.2.2"], targets.Select(t => t.Address));
        Assert.All(targets, t => Assert.True(t.Excluded));
        Assert.Equal("zzzqa-fw.example.test", targets[0].HostName);
        Assert.Equal(TargetKind.NetworkDevice, targets[0].Kind);
        Assert.Null(targets[1].HostName);
        // Only what list and recognition need: MAC and NetBIOS name yes, ports and certificate no.
        Assert.Equal(["net.mac", "netbios.name"], targets[0].Fingerprints.Keys);
        Assert.Empty(targets[0].OpenPorts);
        // deselected.json with the same cleaned list; the run comparison lists every address exactly once.
        Assert.Equal(["192.0.2.1", "192.0.2.2"], DeselectedTargets.Read(session.Store.Directory));
        var data = ItDoku.Report.Compare.CompareWriter.Load(session.Store.Directory);
        Assert.Single(data.Targets, t => t.Address == "192.0.2.1");
        Assert.Single(data.Targets, t => t.Address == "192.0.2.2");
        // The discovery result itself remains unchanged (a copy, not the same object).
        Assert.False(session.Discovered[0].Excluded);
    }

    [Fact]
    public void An_older_run_folder_counts_each_deselected_address_once()
    {
        // Older run: raw deselected.json (whitespace, duplicates), targets.json without deselected ones.
        var dir = Path.Combine(_dir, "old");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "run.json"), JsonSerializer.Serialize(new RunInfo("ZZZ QA Customer", DateTimeOffset.Now), RunStore.Json));
        File.WriteAllText(Path.Combine(dir, "targets.json"), """[{ "Address": "192.0.2.10" }]""");
        File.WriteAllText(Path.Combine(dir, DeselectedTargets.FileName), """[" 192.0.2.5 ", "192.0.2.5", "192.0.2.10"]""");
        var data = ItDoku.Report.Compare.CompareWriter.Load(dir);
        Assert.True(Assert.Single(data.Targets, t => t.Address == "192.0.2.5").Excluded);
        // Counter-check: a queried address is not additionally listed as deselected.
        Assert.False(Assert.Single(data.Targets, t => t.Address == "192.0.2.10").Excluded);
    }

    [Fact]
    public async Task Without_deselection_targets_json_holds_no_excluded_device()
    {
        // Counter-check: what was found and is not deselected is not appended as deselected. Without a network device list so
        // that the run opens no connection without deselection.
        var project = new ProjectDefinition { Customer = "ZZZ QA Customer", OutputDirectory = Path.Combine(_dir, "Output") };
        using var session = new RunSession(project, new SyncProgress<RunEvent>(_ => { }));
        session.Discovered = [new Target { Address = "192.0.2.1", HostName = "zzzqa-fw.example.test" }];
        await session.CollectAsync([], [], Ct);
        Assert.Empty(RunStore.ReadTargets(session.Store.Directory));
    }

    [Fact]
    public async Task Only_a_finished_search_is_recorded()
    {
        // Aborted discovery: a record from an earlier discovery in the same folder is removed, no new one written.
        using var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { }));
        var marker = Path.Combine(session.Store.Directory, SearchRecord.FileName);
        session.Store.WriteJson(SearchRecord.FileName, new SearchRecord(["192.0.2.0/24"], [], DateTimeOffset.Now));
        using (var cts = new CancellationTokenSource())
        {
            await cts.CancelAsync();
            try { await session.DiscoverAsync(null, cts.Token); } catch (OperationCanceledException) { }
        }
        Assert.False(File.Exists(marker));
        // Positive control: a discovery run to completion (here without ranges, so without a connection) is recorded.
        await session.DiscoverAsync(null, Ct);
        Assert.NotNull(SearchRecord.Read(session.Store.Directory));
    }

    [Fact]
    public async Task Chosen_platforms_go_to_project_json_and_leave_the_callers_project_alone()
    {
        var project = Project();
        var chosen = new List<NetworkDeviceEntry> { new("192.0.2.1", "fortigate"), new("192.0.2.2", "aruba-cx") };
        string json;
        using (var session = new RunSession(project, new SyncProgress<RunEvent>(_ => { })))
        {
            await session.CollectAsync([], [], Ct, Deselected, chosen);
            json = File.ReadAllText(Path.Combine(session.Store.Directory, "project.json"));
        }

        Assert.Equal(chosen, Devices(json));
        Assert.Equal([new NetworkDeviceEntry("192.0.2.1", "fortigate")], project.NetworkDevices);
        chosen.Clear(); // own copy in the run, not the caller's list
        Assert.Equal(2, Devices(json).Count);
    }

    [Fact]
    public async Task Without_chosen_platforms_project_json_keeps_the_project_list()
    {
        // Counter-check (command line): without devices the project's list remains.
        var project = Project();
        using var session = new RunSession(project, new SyncProgress<RunEvent>(_ => { }));
        await session.CollectAsync([], [], Ct, Deselected);
        Assert.Equal([new NetworkDeviceEntry("192.0.2.1", "fortigate")], Devices(File.ReadAllText(Path.Combine(session.Store.Directory, "project.json"))));
    }
}
