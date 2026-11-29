using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>Gemeinsame Laufregeln von Oberfläche und Kommandozeile.</summary>
public sealed class RunPlanningTests
{
    private static ProjectDefinition Project(params string[] ranges) => new()
    {
        Customer = "ZZZ QA Kunde",
        OutputDirectory = @"X:\Ausgabe",
        Ranges = [.. ranges],
    };

    [Theory]
    [InlineData("localhost")]
    [InlineData(".")]
    [InlineData("LOCALHOST")]
    public void Without_range_local_names_are_allowed_and_loopback_is_added(string name)
    {
        var project = Project();
        Assert.Empty(RunPlanning.Validate(project, [name]));
        Assert.Equal(["127.0.0.1"], project.Ranges);
    }

    [Fact]
    public void Without_range_the_own_machine_name_is_allowed()
    {
        Assert.Empty(RunPlanning.Validate(Project(), [Environment.MachineName]));
    }

    [Theory]
    [InlineData("srv01.firma.local")]
    [InlineData("10.0.0.5")]
    [InlineData("127.0.0.2")]
    public void Without_range_other_targets_are_refused(string name)
    {
        var project = Project();
        Assert.NotEmpty(RunPlanning.Validate(project, [name]));
        Assert.Empty(project.Ranges); // nichts ergänzt
    }

    [Fact]
    public void Without_range_a_mix_of_local_and_remote_is_refused()
    {
        Assert.NotEmpty(RunPlanning.Validate(Project(), ["localhost", "srv01"]));
        Assert.NotEmpty(RunPlanning.Validate(Project(), []));
        // Gegenprobe: mit Bereich ist dieselbe Mischung in Ordnung
        Assert.Empty(RunPlanning.Validate(Project("10.0.0.0/24"), ["localhost", "srv01"]));
    }

    [Fact]
    public void Invalid_ranges_and_exclusions_are_reported()
    {
        var project = Project("10.0.0.0/24", "kein-bereich");
        project.Exclusions.Add("10.0.0.300");
        var errors = RunPlanning.Validate(project, []);
        Assert.Equal(2, errors.Count);
    }

    [Theory]
    [InlineData(0, 30, 10, false)]
    [InlineData(1, 30, 10, true)]
    [InlineData(64, 30, 10, true)]
    [InlineData(65, 30, 10, false)]
    [InlineData(8, 0, 10, false)]
    [InlineData(8, 600, 10, true)]
    [InlineData(8, 601, 10, false)]
    [InlineData(8, 30, 0, false)]
    [InlineData(8, 30, 240, true)]
    [InlineData(8, 30, 241, false)]
    public void Limits_are_checked(int parallelism, int connectSeconds, int collectorMinutes, bool valid)
    {
        var project = Project("10.0.0.0/24");
        project.Parallelism = parallelism;
        project.ConnectionTimeoutSeconds = connectSeconds;
        project.CollectorTimeoutMinutes = collectorMinutes;
        Assert.Equal(valid, RunPlanning.Validate(project, []).Count == 0);
    }

    [Theory]
    [InlineData(10, 80, 4, true)] // Standard
    [InlineData(1, 10, 1, true)]
    [InlineData(240, 100, 15, true)]
    [InlineData(0, 80, 4, false)]
    [InlineData(241, 80, 4, false)]
    [InlineData(10, 9, 4, false)]
    [InlineData(10, 101, 4, false)]
    [InlineData(10, 80, 0, false)]
    [InlineData(10, 80, 16, false)]
    public void Ups_thresholds_are_checked(int runtime, int load, int age, bool valid)
    {
        var project = Project("10.0.0.0/24");
        project.Ups = new UpsThresholds { RuntimeMinutes = runtime, LoadPercent = load, BatteryAgeYears = age };
        Assert.Equal(valid, RunPlanning.Validate(project, []).Count == 0);
    }

    [Theory]
    [InlineData(5, true)] // Standard
    [InlineData(2, true)]
    [InlineData(1000, true)]
    [InlineData(1, false)]
    [InlineData(1001, false)]
    public void Uplink_threshold_is_checked(int macs, bool valid)
    {
        var project = Project("10.0.0.0/24");
        project.Map = new NetworkMapSettings { UplinkMacs = macs };
        Assert.Equal(valid, RunPlanning.Validate(project, []).Count == 0);
    }

    [Fact]
    public void Ups_threshold_defaults_are_the_agreed_values()
    {
        var ups = new ProjectDefinition().Ups;
        Assert.Equal((10, 80, 4), (ups.RuntimeMinutes, ups.LoadPercent, ups.BatteryAgeYears));
        // Netzwerkkarte: Uplink ab 5 MAC-Adressen (mit dem Nutzer abgestimmt).
        Assert.Equal(5, new ProjectDefinition().Map.UplinkMacs);
    }

    [Fact]
    public void SplitList_keeps_ranges_with_spaces_together()
    {
        Assert.Equal(["10.0.0.5-10.0.0.40", "srv-01", "srv02"], RunPlanning.SplitList("10.0.0.5 - 10.0.0.40\r\nsrv-01, srv02"));
        Assert.Equal(["a", "b", "c"], RunPlanning.SplitList("a;b\tc"));
        Assert.Empty(RunPlanning.SplitList(null));
    }

    [Fact]
    public void Manual_targets_are_trimmed_and_deduplicated()
    {
        var targets = RunPlanning.ManualTargets(["srv01", "SRV01", " ", "10.0.0.5"]);
        Assert.Equal(["srv01", "10.0.0.5"], targets.Select(t => t.Address));
        Assert.All(targets, t => Assert.Equal(TargetKind.Windows, t.Kind));
    }
}
