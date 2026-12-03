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
        // Der Assistent übergibt nur die gewählten Ziele; die abgewählten stehen getrennt im Laufordner (targets.json und damit
        // das Dokument bleiben unverändert), damit der Laufvergleich sie nicht als „nicht mehr gefunden“ meldet.
        using (var session = new RunSession(Project(), new SyncProgress<RunEvent>(_ => { })))
        {
            await session.CollectAsync([], [], Ct, Deselected);
            session.Store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", DateTimeOffset.Now));
            Assert.Equal(Deselected, DeselectedTargets.Read(session.Store.Directory));
            var data = ItDoku.Report.Compare.CompareWriter.Load(session.Store.Directory);
            Assert.All(Deselected, a => Assert.Contains(data.Targets, t => t.Address == a && t.Excluded));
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
