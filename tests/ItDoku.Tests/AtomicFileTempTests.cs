using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Liegengebliebene Zwischendateien von <see cref="AtomicFile"/>: Nur genau deren Namen, nur alte, nur direkt im Ordner und nie
/// über eine Verknüpfung werden entfernt. Alter über die Änderungszeit, nicht durch Warten.
/// </summary>
public sealed class AtomicFileTempTests : IDisposable
{
    private const string Hex = "0123456789abcdef0123456789abcdef";
    private static readonly DateTimeOffset Start = new(2026, 9, 7, 9, 0, 0, TimeSpan.FromHours(2));
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-tmp-" + Guid.NewGuid().ToString("N"));

    public AtomicFileTempTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in Directory.EnumerateDirectories(_dir, "*", SearchOption.AllDirectories).Where(LocalPaths.IsLink).ToList())
            Directory.Delete(d);
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static string Temp(string dir, string name, TimeSpan age)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, "ZZZ QA Zwischendatei");
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow - age);
        return path;
    }

    private static readonly TimeSpan Old = AtomicFile.StaleAfter + TimeSpan.FromMinutes(5);
    private static readonly TimeSpan Fresh = AtomicFile.StaleAfter - TimeSpan.FromMinutes(5);

    [Fact]
    public void Removes_only_old_temps_with_the_name_AtomicFile_gives()
    {
        var stale = Temp(_dir, $"bericht.html.{Hex}.tmp", Old);
        var staleNoExtension = Temp(_dir, $"redaktion.json.{Guid.NewGuid():N}.tmp", Old);
        var fresh = Temp(_dir, $"bericht.docx.{Hex}.tmp", Fresh);
        var keep = new[]
        {
            Temp(_dir, "x.tmp", Old),
            Temp(_dir, "x.123.tmp", Old),
            Temp(_dir, $"x.{Hex.ToUpperInvariant()}.tmp", Old),   // Guid "N" ist klein geschrieben: Großbuchstaben stammen nicht von AtomicFile
            Temp(_dir, $"x.{Hex[..31]}.tmp", Old),
            Temp(_dir, $"x.{Hex}0.tmp", Old),
            Temp(_dir, $"x.{Hex}.tmp.bak", Old),
            Temp(_dir, $"x.{Hex[..31]}g.tmp", Old),
        };
        var sub = Path.Combine(_dir, "unter");
        Directory.CreateDirectory(sub);
        var nested = Temp(sub, $"bericht.html.{Hex}.tmp", Old);
        var folderNamedLikeTemp = Path.Combine(_dir, $"ordner.{Hex.Replace('0', '1')}.tmp");
        Directory.CreateDirectory(folderNamedLikeTemp);
        Directory.SetLastWriteTimeUtc(folderNamedLikeTemp, DateTime.UtcNow - Old);

        AtomicFile.RemoveStaleTemps(_dir);

        Assert.False(File.Exists(stale));
        Assert.False(File.Exists(staleNoExtension));
        Assert.True(File.Exists(fresh));
        Assert.All(keep, k => Assert.True(File.Exists(k), k));
        Assert.True(File.Exists(nested));            // nicht rekursiv
        Assert.True(Directory.Exists(folderNamedLikeTemp));
    }

    [Fact]
    public void The_age_limit_is_StaleAfter()
    {
        var justOver = Temp(_dir, $"a.{Hex}.tmp", AtomicFile.StaleAfter + TimeSpan.FromMinutes(1));
        var justUnder = Temp(_dir, $"b.{Hex}.tmp", AtomicFile.StaleAfter - TimeSpan.FromMinutes(1));
        AtomicFile.RemoveStaleTemps(_dir);
        Assert.False(File.Exists(justOver));
        Assert.True(File.Exists(justUnder));
    }

    [Fact]
    public void Missing_or_empty_directory_does_not_throw()
    {
        AtomicFile.RemoveStaleTemps(Path.Combine(_dir, "gibt-es-nicht"));
        AtomicFile.RemoveStaleTemps(Path.Combine(_dir, "gibt-es-nicht", "auch-nicht"));
        AtomicFile.RemoveStaleTemps("");
        AtomicFile.RemoveStaleTemps(_dir);
        Assert.False(Directory.Exists(Path.Combine(_dir, "gibt-es-nicht")));
    }

    [Fact]
    public void A_directory_that_is_a_junction_is_not_cleaned()
    {
        var outside = Path.Combine(_dir, "fremd");
        Directory.CreateDirectory(outside);
        var target = Temp(outside, $"bericht.html.{Hex}.tmp", Old);
        var link = Path.Combine(_dir, "verknuepft");
        TestJunction.Create(link, outside);
        Assert.True(File.Exists(Path.Combine(link, Path.GetFileName(target))));

        AtomicFile.RemoveStaleTemps(link);
        Assert.True(File.Exists(target));

        // Gegenprobe: derselbe Ordner direkt wird aufgeräumt.
        AtomicFile.RemoveStaleTemps(outside);
        Assert.False(File.Exists(target));
    }

    [Fact]
    public void A_symbolic_link_with_a_temp_name_is_not_followed()
    {
        // Schwach: Die Änderungszeit des Links selbst ist frisch; geprüft wird nur, dass das Ziel bleibt.
        var outside = Path.Combine(_dir, "fremd");
        Directory.CreateDirectory(outside);
        var target = Temp(outside, "wichtig.txt", Old);
        TestJunction.SymbolicLinkOrSkip(Path.Combine(_dir, $"bericht.html.{Hex}.tmp"), target);
        AtomicFile.RemoveStaleTemps(_dir);
        Assert.True(File.Exists(target));
        Assert.Equal("ZZZ QA Zwischendatei", File.ReadAllText(target));
    }

    // ---------- Aufrufer ----------

    private static CollectorOutput Win() => new()
    {
        Collector = "windows", Target = "192.0.2.10", HostName = "zzzqa-srv01.example.invalid", CollectedAt = Start,
        Data = new JsonObject { ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard" } },
    };

    private string NewRun(DateTimeOffset start)
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", start);
        store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", start));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" } });
        store.WriteRaw(Win());
        return store.Directory;
    }

    [Fact]
    public void ReportWriter_WriteAll_removes_stale_temps_in_the_run_folder()
    {
        var run = NewRun(Start);
        var stale = Temp(run, $"bericht.html.{Hex}.tmp", Old);
        var fresh = Temp(run, $"bericht.docx.{Hex}.tmp", Fresh);
        ReportWriter.WriteAll(run, "ZZZ QA Kunde", Start);
        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(fresh));
    }

    [Fact]
    public void CompareWriter_Write_removes_stale_temps_in_the_new_run_folder()
    {
        var old = NewRun(Start.AddDays(-7));
        var run = NewRun(Start);
        var staleNew = Temp(run, $"vergleiche.json.{Hex}.tmp", Old);
        var freshNew = Temp(run, $"a.{Hex}.tmp", Fresh);
        var staleOld = Temp(old, $"vergleiche.json.{Hex}.tmp", Old);
        CompareWriter.Write(old, run, TestContext.Current.CancellationToken);
        Assert.False(File.Exists(staleNew));
        Assert.True(File.Exists(freshNew));
        Assert.True(File.Exists(staleOld)); // der ältere Lauf wird nur gelesen
    }

    [Fact]
    public void CompareWriter_Write_cleans_up_only_after_the_plausibility_checks()
    {
        var old = NewRun(Start.AddDays(-7));
        var run = NewRun(Start);
        var stale = Temp(run, $"vergleiche.json.{Hex}.tmp", Old);
        var ct = TestContext.Current.CancellationToken;
        // Derselbe Lauf, vertauschte Reihenfolge, fremder Ordner: abgelehnt, nichts angefasst.
        Assert.Throws<ArgumentException>(() => CompareWriter.Write(run, run, ct));
        Assert.Throws<ArgumentException>(() => CompareWriter.Write(run, old, ct));
        var notARun = Path.Combine(_dir, "kein-lauf");
        Directory.CreateDirectory(notARun);
        var foreign = Temp(notARun, $"x.{Hex}.tmp", Old);
        Assert.Throws<ArgumentException>(() => CompareWriter.Write(old, notARun, ct));
        Assert.True(File.Exists(stale));
        Assert.True(File.Exists(foreign));

        // Gegenprobe: gültiger Vergleich räumt auf.
        CompareWriter.Write(old, run, ct);
        Assert.False(File.Exists(stale));
    }

    [Fact]
    public void CustomerRedactions_Update_removes_stale_temps_in_the_customer_folder()
    {
        var dir = RunStore.CustomerDirectory(_dir, "ZZZ QA Kunde");
        Directory.CreateDirectory(dir);
        var stale = Temp(dir, $"redaktion.json.{Hex}.tmp", Old);
        var fresh = Temp(dir, $"kunde.json.{Hex}.tmp", Fresh);
        CustomerRedactions.Update(_dir, "ZZZ QA Kunde", r => r.Introduction = "ZZZ QA");
        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(fresh));
    }

    [Fact]
    public void CustomerProfiles_Update_removes_stale_temps_in_the_customer_folder()
    {
        var dir = RunStore.CustomerDirectory(_dir, "ZZZ QA Kunde");
        Directory.CreateDirectory(dir);
        var stale = Temp(dir, $"kunde.json.{Hex}.tmp", Old);
        var fresh = Temp(dir, $"redaktion.json.{Hex}.tmp", Fresh);
        CustomerProfiles.Update(_dir, "ZZZ QA Kunde", _ => { });
        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(fresh));
    }
}
