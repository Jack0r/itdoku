using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// The customer's DNS servers in the profile, run from the profile, run validation and command line. Test data anonymized (ZZZ
/// QA, 10.0.0.x).
/// </summary>
public sealed class DnsProjectTests : IDisposable
{
    private const string Customer = "ZZZ QA Customer";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-dnsprofil-" + Guid.NewGuid().ToString("N"));

    public DnsProjectTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string Output => Path.Combine(_dir, "Output");
    private string ProfilePath => CustomerProfiles.PathIn(RunStore.CustomerDirectory(Output, Customer));

    // ---------- Customer profile ----------

    [Fact]
    public void Dns_servers_round_trip_in_the_profile()
    {
        CustomerProfiles.Update(Output, Customer, p => p.DnsServers = ["10.0.0.3", "10.0.0.2"]);
        var loaded = CustomerProfiles.Load(Output, Customer)!;
        Assert.Equal(["10.0.0.3", "10.0.0.2"], loaded.DnsServers); // Order = order of querying
        Assert.Equal(3, CustomerProfile.CurrentVersion);
        Assert.Equal(CustomerProfile.CurrentVersion, loaded.Version);
        // Counter-check: a profile without the setting has none.
        CustomerProfiles.Update(Output, Customer, p => p.DnsServers = []);
        Assert.Empty(CustomerProfiles.Load(Output, Customer)!.DnsServers);
    }

    [Fact]
    public void Hand_edited_null_or_blank_dns_servers_load_cleaned()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(ProfilePath)!);
        File.WriteAllText(ProfilePath, "{ \"Version\": 2, \"Customer\": \"ZZZ QA Customer\", \"DnsServers\": null }");
        Assert.Empty(CustomerProfiles.Load(Output, Customer)!.DnsServers);
        File.WriteAllText(ProfilePath, "{ \"Version\": 2, \"Customer\": \"ZZZ QA Customer\", \"DnsServers\": [ \"10.0.0.2\", null, \" \" ] }");
        Assert.Equal(["10.0.0.2"], CustomerProfiles.Load(Output, Customer)!.DnsServers);
    }

    [Fact]
    public void Version_1_profile_is_updated_newer_one_is_not_overwritten()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(ProfilePath)!);
        File.WriteAllText(ProfilePath, "{ \"Version\": 1, \"Customer\": \"ZZZ QA Customer\", \"Ranges\": [ \"10.0.0.0/24\" ] }");
        var v1 = CustomerProfiles.Load(Output, Customer)!;
        Assert.Empty(v1.DnsServers);
        CustomerProfiles.Update(Output, Customer, p => p.DnsServers = ["10.0.0.2"]);
        var updated = CustomerProfiles.Load(Output, Customer)!;
        Assert.Equal(3, updated.Version);
        Assert.Equal(["10.0.0.0/24"], updated.Ranges); // nothing lost
        Assert.Equal(["10.0.0.2"], updated.DnsServers);

        var newer = $"{{ \"Version\": {CustomerProfile.CurrentVersion + 1}, \"Customer\": \"ZZZ QA Customer\", \"DnsServers\": [ \"10.0.0.9\" ] }}";
        File.WriteAllText(ProfilePath, newer);
        Assert.Throws<IOException>(() => CustomerProfiles.Update(Output, Customer, p => p.DnsServers = []));
        Assert.Equal(newer, File.ReadAllText(ProfilePath));
    }

    [Fact]
    public void Record_run_takes_the_dns_servers_of_the_run()
    {
        var customerDir = RunStore.CustomerDirectory(Output, Customer);
        var runDir = Path.Combine(customerDir, "2026-07-20_090000");
        Directory.CreateDirectory(runDir);
        var p = new CustomerProfile { Customer = Customer, DnsServers = ["10.0.0.9"] };
        CustomerProfiles.RecordRun(p, new CustomerProfile { Customer = Customer, DnsServers = ["10.0.0.2"] }, Guid.NewGuid(),
            new DateTimeOffset(2026, 7, 20, 9, 0, 0, TimeSpan.FromHours(2)), customerDir, runDir);
        Assert.Equal(["10.0.0.2"], p.DnsServers);
        // Counter-check: a run without DNS servers empties the list (the technician removed them).
        CustomerProfiles.RecordRun(p, new CustomerProfile { Customer = Customer }, Guid.NewGuid(),
            new DateTimeOffset(2026, 7, 21, 9, 0, 0, TimeSpan.FromHours(2)), customerDir, runDir);
        Assert.Empty(p.DnsServers);
    }

    // ---------- Run from the profile ----------

    private static CustomerProfile Profile() => new() { Customer = Customer, Ranges = ["10.0.0.0/24"], DnsServers = ["10.0.0.2", "10.0.0.3"] };

    private static ProjectDefinition Cli(params string[] dns) => new()
    {
        Customer = "ignored", OutputDirectory = @"C:\ZZZQA\Output", DnsServers = [.. dns],
    };

    [Fact]
    public void Command_line_dns_replaces_the_profile_servers()
    {
        Assert.Equal(["10.0.0.2", "10.0.0.3"], ProfileRun.Project(Profile(), Cli(), new ProfileOverrides()).DnsServers);
        Assert.Equal(["10.0.0.4"], ProfileRun.Project(Profile(), Cli("10.0.0.4"), new ProfileOverrides()).DnsServers);
        // Own list: the caller's profile remains unchanged.
        var profile = Profile();
        ProfileRun.Project(profile, Cli(), new ProfileOverrides()).DnsServers.Add("10.0.0.99");
        Assert.Equal(["10.0.0.2", "10.0.0.3"], profile.DnsServers);
    }

    [Fact]
    public void Snapshot_writes_the_servers_of_this_run_back()
    {
        var profile = Profile();
        var project = ProfileRun.Project(profile, Cli("10.0.0.4"), new ProfileOverrides());
        var now = ProfileRun.Snapshot(profile, project, project.Ranges, [], true, [], []);
        Assert.Equal(["10.0.0.4"], now.DnsServers);
        var unchanged = ProfileRun.Snapshot(profile, ProfileRun.Project(profile, Cli(), new ProfileOverrides()), ["10.0.0.0/24"], [], true, [], []);
        Assert.Equal(["10.0.0.2", "10.0.0.3"], unchanged.DnsServers);
    }

    // ---------- Run validation ----------

    private static ProjectDefinition Project(params string[] dns) => new()
    {
        Customer = Customer, OutputDirectory = @"X:\Output", Ranges = ["10.0.0.0/24"], DnsServers = [.. dns],
    };

    [Fact]
    public void Validate_accepts_dns_servers_in_scope()
    {
        Assert.Empty(RunPlanning.Validate(Project("10.0.0.2", "10.0.0.3"), []));
        Assert.Empty(RunPlanning.Validate(Project(), []));
    }

    [Theory]
    [InlineData("dc01.example.invalid", "specify it as an IP address")]
    [InlineData("10.1", "specify it as an IP address")]
    [InlineData("10.0.1.2", "add the range")]
    [InlineData("8.8.8.8", "add the range")]
    public void Validate_refuses_names_and_servers_outside_scope(string dns, string message)
    {
        var errors = RunPlanning.Validate(Project("10.0.0.2", dns), []);
        Assert.Contains(message, Assert.Single(errors));
    }

    [Fact]
    public void Validate_excluded_dns_server_is_an_error()
    {
        var p = Project("10.0.0.2");
        p.Exclusions = ["10.0.0.2"];
        Assert.Contains("is excluded", Assert.Single(RunPlanning.Validate(p, [])));
    }

    [Fact]
    public void Validate_checks_dns_only_with_readable_ranges()
    {
        // With a broken range only its message; the DNS check would give wrong reasons without a range.
        var p = Project("dc01.example.invalid");
        p.Ranges.Add("not-a-range");
        var errors = RunPlanning.Validate(p, []);
        Assert.Single(errors);
        Assert.DoesNotContain("DNS server", errors[0]);
    }

    [Fact]
    public void Validate_skips_dns_for_a_pure_rvtools_import()
    {
        // A pure import asks no DNS: an unsuitable entry should not prevent it.
        var import = Project("zzzqa-dc01.example.invalid");
        import.RvToolsFiles = [@"X:\ZZZQA\rvtools.xlsx"];
        Assert.DoesNotContain(RunPlanning.Validate(import, []), e => e.Contains("DNS server", StringComparison.Ordinal));
        // Counter-check: with targets it is no longer a pure import.
        var withTargets = Project("zzzqa-dc01.example.invalid");
        withTargets.RvToolsFiles = [@"X:\ZZZQA\rvtools.xlsx"];
        Assert.Contains(RunPlanning.Validate(withTargets, ["10.0.0.5"]), e => e.Contains("DNS server", StringComparison.Ordinal));
    }

    [Fact]
    public void Profile_changes_name_the_dns_servers()
    {
        var before = Profile();
        var now = Profile();
        Assert.DoesNotContain("DNS server", ProfileChanges.Changed(before, now));
        now.DnsServers = ["10.0.0.3", "10.0.0.2"]; // only the order: changes the querying
        Assert.Equal(["DNS server"], ProfileChanges.Changed(before, now));
        now.DnsServers = [];
        Assert.Equal(["DNS server"], ProfileChanges.Changed(before, now));
    }

    // ---------- Command line (against the source code, the tests do not reference the CLI project) ----------

    [Fact]
    public void Cli_run_accepts_dns_and_puts_it_into_the_project()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var source = File.ReadAllText(Path.Combine(dir.FullName, "src", "ItDoku.Cli", "CliMain.cs"));
        var allowed = Regex.Match(source, "\\[\"run\"\\] = \\[(.*?)\\]").Groups[1].Value;
        Assert.Contains("\"dns\"", allowed);
        Assert.Contains("\"range\"", allowed); // Counter-check: the list was really found
        Assert.Contains("DnsServers = o.Many(\"dns\")", source);
        foreach (var language in new[] { "en", "de" }) // mentioned in the help
            Assert.Contains("--dns <IP>", File.ReadAllText(Path.Combine(dir.FullName, "src", "ItDoku.Cli", "Help", language + ".txt")));
        Assert.DoesNotContain("\"dns\"", Regex.Match(source, "\\[\"report\"\\] = \\[(.*?)\\]").Groups[1].Value);
    }
}
