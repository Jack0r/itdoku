using System.Net;
using System.Text.Json;
using ItDoku.Core.Model;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// The customer's DNS servers in the wizard: suggestions without a DNS query (the machine's DNS servers replaced), apply, run
/// check, load and save profile. Test data anonymized (ZZZ QA, 10.0.0.x).
/// </summary>
public sealed partial class WizardViewModelTests
{
    private static Target Dc(string address) =>
        new() { Address = address, HostName = "zzzqa-dc01.example.invalid", OpenPorts = [88, 135, 389, 445], Kind = TargetKind.Windows };

    [Fact]
    public async Task Dns_suggestions_without_devices_come_from_this_computer()
    {
        var (vm, _, _) = Create();
        vm.LocalDnsServers = () => [IPAddress.Parse("10.0.0.1"), IPAddress.Parse("192.168.178.1")];
        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.1", "192.168.178.1"], vm.DnsSuggestions.Select(s => s.Address));
        Assert.All(vm.DnsSuggestions, s => Assert.Equal("DNS server of this computer", s.Reason));
        Assert.False(vm.DnsSuggestions[0].HasProblem);
        Assert.True(vm.DnsSuggestions[1].HasProblem); // outside 10.0.0.0/24
        Assert.Contains("add the range", vm.DnsSuggestions[1].Problem);
        Assert.Contains("domain controllers first", vm.DnsSuggestStatus);

        // Counter-check: without a server on the machine, without discovery and without an earlier run no suggestions, with a
        // hint.
        vm.LocalDnsServers = () => [];
        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        Assert.Empty(vm.DnsSuggestions);
        Assert.StartsWith("No suggestions. After a device discovery", vm.DnsSuggestStatus);
    }

    [Fact]
    public async Task Dns_suggestions_put_found_domain_controllers_first()
    {
        var (vm, engine, _) = Create();
        vm.LocalDnsServers = () => [IPAddress.Parse("10.0.0.1")];
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.10"), Dc("10.0.0.20")]);
        await GoToTargets(vm);
        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.20", "10.0.0.1"], vm.DnsSuggestions.Select(s => s.Address));
        Assert.StartsWith("Domain controller zzzqa-dc01.example.invalid", vm.DnsSuggestions[0].Reason);
    }

    [Fact]
    public async Task Dns_suggestions_read_the_latest_run_of_the_customer()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Output");
        var customerDir = RunStore.CustomerDirectory(output, "ZZZ QA Customer");
        var older = MakeRun(Path.Combine(customerDir, "2026-05-04_090000"), RunA, Guid.NewGuid());
        var newer = MakeRun(Path.Combine(customerDir, "2026-05-11_090000"), RunB, Guid.NewGuid());
        File.WriteAllText(Path.Combine(older, "targets.json"), JsonSerializer.Serialize(new[] { Dc("10.0.0.30") }, RunStore.Json));
        File.WriteAllText(Path.Combine(newer, "targets.json"), JsonSerializer.Serialize(new[] { Dc("10.0.0.20") }, RunStore.Json));
        CustomerProfiles.Update(output, "ZZZ QA Customer", p => p.Ranges = ["10.0.0.0/24"]);
        var (vm, _, _) = CreateWith(new FileCustomerProfiles(), output);
        vm.LocalDnsServers = () => [];
        await vm.LoadProfileCommand.ExecuteAsync(null);
        // Message with state: the test once failed in the full run and could not be reproduced.
        Assert.True(vm.ProfileRuns.Count(r => r.Found) == 2, $"{vm.ProfileStatus} | "
            + string.Join("; ", vm.ProfileRuns.Select(r => $"{r.FullPath} found={r.Found} remote={r.Remote}")));

        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        // Only the most recent run: the older one's DC is not there.
        Assert.True(vm.DnsSuggestions.Select(s => s.Address).SequenceEqual(["10.0.0.20"]),
            $"{vm.DnsSuggestStatus} | " + string.Join(", ", vm.DnsSuggestions.Select(s => s.Address)));
    }

    [Fact]
    public async Task Adding_a_suggestion_appends_it_once_and_removes_it_from_the_list()
    {
        var (vm, _, _) = Create();
        vm.LocalDnsServers = () => [IPAddress.Parse("10.0.0.1"), IPAddress.Parse("10.0.0.2")];
        vm.DnsServersText = "10.0.0.3";
        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        var first = vm.DnsSuggestions[0];
        vm.AddDnsServerCommand.Execute(first);
        Assert.Equal("10.0.0.3" + Environment.NewLine + "10.0.0.1", vm.DnsServersText);
        Assert.DoesNotContain(first, vm.DnsSuggestions);
        Assert.Single(vm.DnsSuggestions);

        // Already entered: not twice. null: nothing.
        vm.AddDnsServerCommand.Execute(first);
        Assert.Equal("10.0.0.3" + Environment.NewLine + "10.0.0.1", vm.DnsServersText);
        vm.AddDnsServerCommand.Execute(null);
        Assert.Single(vm.DnsSuggestions);

        // Entered ones are not named again at the next suggestion.
        await vm.SuggestDnsServersCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.2"], vm.DnsSuggestions.Select(s => s.Address));
    }

    [Fact]
    public async Task Dns_suggestions_are_cleared_on_other_customer_output_or_new_run()
    {
        var (vm, _, _) = Create();
        vm.LocalDnsServers = () => [IPAddress.Parse("10.0.0.1")];
        async Task Suggest()
        {
            await vm.SuggestDnsServersCommand.ExecuteAsync(null);
            Assert.Single(vm.DnsSuggestions); // positive control before each switch
            Assert.NotEqual("", vm.DnsSuggestStatus);
        }

        await Suggest();
        vm.Customer = "ZZZ QA Other";
        Assert.Empty(vm.DnsSuggestions);
        Assert.Equal("", vm.DnsSuggestStatus);

        await Suggest();
        vm.OutputDirectory = @"X:\Other output";
        Assert.Empty(vm.DnsSuggestions);
        Assert.Equal("", vm.DnsSuggestStatus);

        await Suggest();
        vm.NewRunCommand.Execute(null);
        Assert.Empty(vm.DnsSuggestions);
        Assert.Equal("", vm.DnsSuggestStatus);
    }

    [Fact]
    public async Task Dns_servers_go_into_the_run_and_invalid_ones_stop_on_the_first_step()
    {
        var (vm, engine, _) = Create();
        vm.DnsServersText = "zzzqa-dc01.example.invalid";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm.Step);
        Assert.Contains("specify it as an IP address", vm.Error);
        Assert.Equal(0, engine.Starts);

        // Counter-check: an IP in range goes further and is in the run's project.
        vm.DnsServersText = "10.0.0.3" + Environment.NewLine + "10.0.0.2";
        await GoToTargets(vm);
        Assert.Equal(["10.0.0.3", "10.0.0.2"], engine.LastRun!.Project.DnsServers);
    }

    [Fact]
    public async Task Dns_servers_are_loaded_from_and_saved_into_the_profile()
    {
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile { Customer = "ZZZ QA Customer", Ranges = ["10.0.0.0/24"], DnsServers = ["10.0.0.2", "10.0.0.3"] });
        var (vm, _, _) = CreateWith(profiles);
        Assert.Equal("", vm.DnsServersText); // Counter-check: only on button press
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.Equal("10.0.0.2" + Environment.NewLine + "10.0.0.3", vm.DnsServersText);
        Assert.Contains("2 DNS servers", vm.ProfileStatus);

        vm.DnsServersText = "10.0.0.4";
        vm.ManualTargetsText = "10.0.0.5";
        vm.UseDiscovery = false;
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Equal(["10.0.0.4"], profiles.Load(FakeOutput, "ZZZ QA Customer")!.DnsServers);
    }
}
