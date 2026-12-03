using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Dateien eines Laufordners werden nie über eine Verknüpfung gelesen: Sie könnte auf eine Freigabe zeigen, und schon das
/// Lesen wäre eine Anmeldung dort. Symbolische Links auf Dateien brauchen Entwicklermodus oder Adminrechte; ohne sie werden
/// diese Fälle sichtbar übersprungen. Junctions (Ordner) gehen immer.
/// </summary>
public sealed class LinkReadTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2026, 8, 3, 9, 0, 0, TimeSpan.FromHours(2));
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-linklesen-" + Guid.NewGuid().ToString("N"));
    private readonly string _outside;

    public LinkReadTests()
    {
        Directory.CreateDirectory(_dir);
        _outside = Path.Combine(_dir, "fremd");
        Directory.CreateDirectory(_outside);
    }

    public void Dispose()
    {
        // Junctions zuerst lösen, damit das rekursive Löschen nicht ins Ziel läuft.
        foreach (var d in Directory.EnumerateDirectories(_dir, "*", SearchOption.AllDirectories).Where(LocalPaths.IsLink).ToList())
            Directory.Delete(d);
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static CollectorOutput Win(string target) => new()
    {
        Collector = "windows", Target = target, HostName = "zzzqa-srv.example.invalid",
        Data = new JsonObject { ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard" } },
    };

    private string Run(string name)
    {
        var dir = Path.Combine(_dir, name);
        Directory.CreateDirectory(dir);
        using var store = RunStore.Open(dir);
        store.WriteRaw(Win("192.0.2.10"));
        return dir;
    }

    // ---------- raw als Junction ----------

    [Fact]
    public void ReadRaw_does_not_follow_a_raw_folder_that_is_a_junction()
    {
        var real = Run("echt");
        Assert.Single(RunStore.ReadRaw(real)); // Gegenprobe: normaler Ordner wird gelesen

        var linked = Path.Combine(_dir, "verknuepft");
        Directory.CreateDirectory(linked);
        TestJunction.Create(Path.Combine(linked, "raw"), Path.Combine(real, "raw"));
        Assert.True(Directory.EnumerateFiles(Path.Combine(linked, "raw"), "*.json", SearchOption.AllDirectories).Any()); // die Junction führt wirklich hin
        Assert.Empty(RunStore.ReadRaw(linked));
    }

    // ---------- Dateien: Gegenproben mit normalen Dateien ----------

    private static readonly string TargetsJson = JsonSerializer.Serialize(new[] { new Target { Address = "192.0.2.10" } }, RunStore.Json);
    private static readonly string RunJson = JsonSerializer.Serialize(new RunInfo("ZZZ QA Kunde", Start), RunStore.Json);
    private static readonly string SearchJson = JsonSerializer.Serialize(new SearchRecord(["192.0.2.0/24"], [], Start), RunStore.Json);
    private static readonly string DeselectedJson = JsonSerializer.Serialize(new[] { "192.0.2.99" }, RunStore.Json);

    private string IndexJson(string run)
    {
        File.WriteAllText(Path.Combine(run, "bericht.docx"), "x");
        File.WriteAllText(Path.Combine(run, "bericht.html"), "x");
        return JsonSerializer.Serialize(new[] { new ComparisonEntry("2026-07-01_090000", Start.AddDays(-30), "bericht.docx", "bericht.html") }, RunStore.Json);
    }

    [Fact]
    public void Normal_marker_files_are_read()
    {
        var run = Run("normal");
        File.WriteAllText(Path.Combine(run, "run.json"), RunJson);
        File.WriteAllText(Path.Combine(run, "targets.json"), TargetsJson);
        File.WriteAllText(Path.Combine(run, SearchRecord.FileName), SearchJson);
        File.WriteAllText(Path.Combine(run, DeselectedTargets.FileName), DeselectedJson);
        File.WriteAllText(Path.Combine(run, CompareWriter.IndexFile), IndexJson(run));

        Assert.Equal("ZZZ QA Kunde", RunInfo.Read(run)!.Customer);
        Assert.Equal("192.0.2.10", Assert.Single(RunStore.ReadTargets(run)).Address);
        Assert.Equal(["192.0.2.0/24"], SearchRecord.Read(run)!.Ranges);
        Assert.Equal(["192.0.2.99"], DeselectedTargets.Read(run));
        Assert.Single(CompareWriter.ReadIndex(run));
        var loaded = CompareWriter.Load(run);
        Assert.True(loaded.TargetsKnown);
        Assert.Contains(loaded.Targets, t => t.Address == "192.0.2.10");
        Assert.Contains(loaded.Targets, t => t.Address == "192.0.2.99" && t.Excluded);
    }

    // ---------- Dateien als symbolischer Link (braucht Rechte) ----------

    /// <summary>Legt die Datei außerhalb an und unter ihrem Namen im Laufordner einen symbolischen Link darauf.</summary>
    private void Linked(string run, string name, string content)
    {
        var target = Path.Combine(_outside, name);
        File.WriteAllText(target, content);
        TestJunction.SymbolicLinkOrSkip(Path.Combine(run, name), target);
        Assert.Equal(content, File.ReadAllText(Path.Combine(run, name))); // der Link führt wirklich hin
    }

    [Fact]
    public void RunInfo_is_not_read_through_a_link()
    {
        var run = Run("runjson");
        Linked(run, "run.json", RunJson);
        Assert.Null(RunInfo.Read(run));
    }

    [Fact]
    public void Targets_are_not_read_through_a_link()
    {
        var run = Run("targets");
        File.WriteAllText(Path.Combine(run, "run.json"), RunJson);
        Linked(run, "targets.json", TargetsJson);
        Assert.Empty(RunStore.ReadTargets(run));
        var loaded = CompareWriter.Load(run);
        Assert.False(loaded.TargetsKnown);
        Assert.Empty(loaded.Targets);
    }

    [Fact]
    public void Search_record_is_not_read_through_a_link()
    {
        var run = Run("suche");
        Linked(run, SearchRecord.FileName, SearchJson);
        Assert.Null(SearchRecord.Read(run));
    }

    [Fact]
    public void Deselected_targets_are_not_read_through_a_link()
    {
        var run = Run("abgewaehlt");
        Linked(run, DeselectedTargets.FileName, DeselectedJson);
        Assert.Empty(DeselectedTargets.Read(run));
    }

    [Fact]
    public void Comparison_index_is_not_read_through_a_link()
    {
        var run = Run("index");
        Linked(run, CompareWriter.IndexFile, IndexJson(run));
        Assert.Empty(CompareWriter.ReadIndex(run));
    }
}
