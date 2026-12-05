using System.Text.Json;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// Die im Assistenten je Gerät gewählten Plattformen gehen an den Lauf und stehen in dessen project.json; das Projekt des
/// Aufrufers bleibt dabei unverändert (es gehört dem Assistenten, der Lauf läuft in einem anderen Thread).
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
        Customer = "ZZZ QA Kunde",
        OutputDirectory = Path.Combine(_dir, "Ausgabe"),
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

    // Ohne Ziele und mit beiden Adressen als abgewählt: Der Lauf baut keine Verbindung auf.
    private static readonly string[] Deselected = ["192.0.2.1", "192.0.2.2"];

    [Fact]
    public async Task Deselected_addresses_are_kept_for_the_run_comparison()
    {
        // Der Assistent übergibt nur die gewählten Ziele; die abgewählten stehen zusätzlich im Laufordner, damit der
        // Laufvergleich sie nicht als „nicht mehr gefunden“ meldet.
        using (var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { })))
        {
            await session.CollectAsync([], [], Ct, Deselected);
            session.Store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", DateTimeOffset.Now));
            Assert.Equal(Deselected, DeselectedTargets.Read(session.Store.Directory));
            var data = ItDoku.Report.Compare.CompareWriter.Load(session.Store.Directory);
            Assert.All(Deselected, a => Assert.Single(data.Targets, t => t.Address == a && t.Excluded));
        }
        // Gegenprobe (Befehlszeile, nichts abgewählt): keine Datei, keine abgewählten Ziele.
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
        // Gefunden bei der Suche (ohne Netz nachgestellt): 192.0.2.1 mit Name, 192.0.2.2 abgewählt, aber bloß als Adresse bekannt.
        var found = new Target { Address = "192.0.2.1", HostName = "zzzqa-fw.example.test", Kind = TargetKind.NetworkDevice, OpenPorts = [443] };
        found.Fingerprints[TargetFacts.Mac] = "00:00:5E:00:53:01";
        found.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-FW";
        found.Fingerprints["tls.subject"] = "CN=zzzqa-fw.example.test";
        session.Discovered = [found];
        await session.CollectAsync([], [], Ct, [" 192.0.2.1 ", "192.0.2.2", "192.0.2.2", "192.0.2.2 "]);
        session.Store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", DateTimeOffset.Now));

        var targets = RunStore.ReadTargets(session.Store.Directory);
        Assert.Equal(["192.0.2.1", "192.0.2.2"], targets.Select(t => t.Address));
        Assert.All(targets, t => Assert.True(t.Excluded));
        Assert.Equal("zzzqa-fw.example.test", targets[0].HostName);
        Assert.Equal(TargetKind.NetworkDevice, targets[0].Kind);
        Assert.Null(targets[1].HostName);
        // Nur, was Liste und Wiedererkennen brauchen: MAC und NetBIOS-Name ja, Ports und Zertifikat nicht.
        Assert.Equal(["net.mac", "netbios.name"], targets[0].Fingerprints.Keys);
        Assert.Empty(targets[0].OpenPorts);
        // abgewaehlt.json mit derselben bereinigten Liste; der Laufvergleich führt jede Adresse genau einmal.
        Assert.Equal(["192.0.2.1", "192.0.2.2"], DeselectedTargets.Read(session.Store.Directory));
        var data = ItDoku.Report.Compare.CompareWriter.Load(session.Store.Directory);
        Assert.Single(data.Targets, t => t.Address == "192.0.2.1");
        Assert.Single(data.Targets, t => t.Address == "192.0.2.2");
        // Das Suchergebnis selbst bleibt unverändert (Kopie, nicht dasselbe Objekt).
        Assert.False(session.Discovered[0].Excluded);
    }

    [Fact]
    public void An_older_run_folder_counts_each_deselected_address_once()
    {
        // Älterer Lauf: abgewaehlt.json roh (Leerraum, doppelt), targets.json ohne Abgewählte.
        var dir = Path.Combine(_dir, "alt");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "run.json"), JsonSerializer.Serialize(new RunInfo("ZZZ QA Kunde", DateTimeOffset.Now), RunStore.Json));
        File.WriteAllText(Path.Combine(dir, "targets.json"), """[{ "Address": "192.0.2.10" }]""");
        File.WriteAllText(Path.Combine(dir, DeselectedTargets.FileName), """[" 192.0.2.5 ", "192.0.2.5", "192.0.2.10"]""");
        var data = ItDoku.Report.Compare.CompareWriter.Load(dir);
        Assert.True(Assert.Single(data.Targets, t => t.Address == "192.0.2.5").Excluded);
        // Gegenprobe: Eine abgefragte Adresse wird nicht zusätzlich als abgewählt geführt.
        Assert.False(Assert.Single(data.Targets, t => t.Address == "192.0.2.10").Excluded);
    }

    [Fact]
    public async Task Without_deselection_targets_json_holds_no_excluded_device()
    {
        // Gegenprobe: Gefundenes, das nicht abgewählt ist, wird nicht als abgewählt angehängt. Ohne Netzwerkgeräte-Liste,
        // damit der Lauf ohne Abwahl keine Verbindung aufbaut.
        var project = new ProjectDefinition { Customer = "ZZZ QA Kunde", OutputDirectory = Path.Combine(_dir, "Ausgabe") };
        using var session = new RunSession(project, new SyncProgress<RunEvent>(_ => { }));
        session.Discovered = [new Target { Address = "192.0.2.1", HostName = "zzzqa-fw.example.test" }];
        await session.CollectAsync([], [], Ct);
        Assert.Empty(RunStore.ReadTargets(session.Store.Directory));
    }

    [Fact]
    public async Task Only_a_finished_search_is_recorded()
    {
        // Abgebrochene Suche: Ein Vermerk aus einer früheren Suche im selben Ordner wird entfernt, kein neuer geschrieben.
        using var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { }));
        var marker = Path.Combine(session.Store.Directory, SearchRecord.FileName);
        session.Store.WriteJson(SearchRecord.FileName, new SearchRecord(["192.0.2.0/24"], [], DateTimeOffset.Now));
        using (var cts = new CancellationTokenSource())
        {
            await cts.CancelAsync();
            try { await session.DiscoverAsync(null, cts.Token); } catch (OperationCanceledException) { }
        }
        Assert.False(File.Exists(marker));
        // Positivkontrolle: Eine zu Ende gelaufene Suche (hier ohne Bereiche, also ohne Verbindung) wird vermerkt.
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
        chosen.Clear(); // eigene Kopie im Lauf, nicht die Liste des Aufrufers
        Assert.Equal(2, Devices(json).Count);
    }

    [Fact]
    public async Task Without_chosen_platforms_project_json_keeps_the_project_list()
    {
        // Gegenprobe (Befehlszeile): ohne devices bleibt die Liste des Projekts.
        var project = Project();
        using var session = new RunSession(project, new SyncProgress<RunEvent>(_ => { }));
        await session.CollectAsync([], [], Ct, Deselected);
        Assert.Equal([new NetworkDeviceEntry("192.0.2.1", "fortigate")], Devices(File.ReadAllText(Path.Combine(session.Store.Directory, "project.json"))));
    }
}
