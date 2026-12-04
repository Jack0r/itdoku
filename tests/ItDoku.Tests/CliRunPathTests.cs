using System.Diagnostics;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// <c>report --run</c> und <c>compare --run/--old</c> nehmen nur lokale Laufordner ohne Verknüpfung auf dem Weg. Die Tests
/// referenzieren das CLI-Projekt nicht; sie starten die gebaute itdoku-cli.exe derselben Konfiguration (nach
/// <c>dotnet build ItDoku.slnx</c>). Belegt wird „ohne Lesen“ dadurch, dass im echten Laufordner hinter der Junction nichts entsteht.
/// </summary>
public sealed partial class CliRunPathTests : IDisposable
{
    // Ohne Umlaut: Die Konsole der CLI schreibt umgeleitet in der OEM-Codepage.
    private const string Rejected = "liegt im Netzwerk oder hinter einer Verkn";
    private const string Unc = @"\\zzzqa.example.invalid\freigabe\lauf";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-cli-pfad-" + Guid.NewGuid().ToString("N"));

    public CliRunPathTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in Directory.EnumerateDirectories(_dir, "*", SearchOption.AllDirectories).Where(LocalPaths.IsLink).ToList())
            Directory.Delete(d);
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static string Cli()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var config = AppContext.BaseDirectory.Contains(@"\Release\", StringComparison.OrdinalIgnoreCase) ? "Release" : "Debug";
        var exe = Path.Combine(dir.FullName, "src", "ItDoku.Cli", "bin", config, "net10.0-windows", "itdoku-cli.exe");
        if (!File.Exists(exe)) Assert.Fail($"{exe} fehlt: zuerst dotnet build ItDoku.slnx");
        return exe;
    }

    private static (int Exit, string Out, string Err) Run(params string[] args)
    {
        var info = new ProcessStartInfo(Cli()) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        var stdout = p.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stderr = p.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        if (!p.WaitForExit(TimeSpan.FromSeconds(120)))
        {
            p.Kill(entireProcessTree: true);
            Assert.Fail("itdoku-cli beendet sich nicht: " + string.Join(" ", args));
        }
        return (p.ExitCode, stdout.Result, stderr.Result);
    }

    private string NewRun(DateTimeOffset start)
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", start);
        store.WriteJson("run.json", new RunInfo("ZZZ QA Kunde", start));
        store.WriteJson("targets.json", new[] { new Target { Address = "192.0.2.10" } });
        store.WriteRaw(new CollectorOutput
        {
            Collector = "windows", Target = "192.0.2.10", HostName = "zzzqa-srv01.example.invalid", CollectedAt = start,
            Data = new JsonObject { ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard" } },
        });
        return store.Directory;
    }

    private static readonly DateTimeOffset Earlier = new(2026, 10, 5, 9, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset Later = new(2026, 10, 12, 9, 0, 0, TimeSpan.FromHours(2));

    private string Junction(string name, string target)
    {
        var link = Path.Combine(_dir, name);
        TestJunction.Create(link, target);
        Assert.True(File.Exists(Path.Combine(link, "run.json"))); // die Junction führt wirklich zum Lauf
        return link;
    }

    private static string[] Documents(string run) =>
        Directory.GetFiles(run, "*.html").Concat(Directory.GetFiles(run, "*.docx")).ToArray();

    [Fact]
    public void Report_rejects_a_run_behind_a_junction_without_writing_there()
    {
        var run = NewRun(Earlier);
        var link = Junction("verknuepft", run);
        var (exit, _, err) = Run("report", "--run", link);
        Assert.Equal(1, exit);
        Assert.Contains("--run", err, StringComparison.Ordinal);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);
        Assert.Empty(Documents(run));
    }

    [Fact]
    public void Report_rejects_a_unc_path()
    {
        var (exit, _, err) = Run("report", "--run", Unc);
        Assert.Equal(1, exit);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);
    }

    [Fact]
    public void Report_accepts_a_local_run()
    {
        var run = NewRun(Earlier);
        var (exit, _, err) = Run("report", "--run", run);
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Documents(run));
    }

    [Fact]
    public void Compare_rejects_run_or_old_behind_a_junction_or_on_a_share()
    {
        var old = NewRun(Earlier);
        var run = NewRun(Later);
        var oldLink = Junction("alt-verknuepft", old);
        var newLink = Junction("neu-verknuepft", run);

        var (exit, _, err) = Run("compare", "--run", newLink, "--old", old);
        Assert.Equal(1, exit);
        Assert.Contains("--run", err, StringComparison.Ordinal);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);

        (exit, _, err) = Run("compare", "--run", run, "--old", oldLink);
        Assert.Equal(1, exit);
        Assert.Contains("--old", err, StringComparison.Ordinal);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);

        (exit, _, err) = Run("compare", "--run", run, "--old", Unc);
        Assert.Equal(1, exit);
        Assert.Contains("--old", err, StringComparison.Ordinal);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);

        (exit, _, err) = Run("compare", "--run", Unc);
        Assert.Equal(1, exit);
        Assert.Contains(Rejected, err, StringComparison.Ordinal);

        Assert.Empty(Directory.GetFiles(run, "Aenderungen_*"));
        Assert.Empty(Documents(old));

        // Gegenprobe: beide lokal, ohne Verknüpfung.
        (exit, _, err) = Run("compare", "--run", run, "--old", old);
        Assert.True(exit == 0, err);
        Assert.NotEmpty(Directory.GetFiles(run, "Aenderungen_*"));
    }
}
