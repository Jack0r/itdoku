using System.Text.Json;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Customer profile in the wizard: load only on button press, save at run start without secrets, suggestions in the device
/// list, credential templates and the run list with path correction. Test data anonymized (ZZZ QA, 10.0.0.x, 192.0.2.x).
/// </summary>
public sealed partial class WizardViewModelTests
{
    /// <summary>Profiles in memory; writes nothing to disk.</summary>
    private sealed class FakeProfiles : ICustomerProfiles
    {
        private readonly Dictionary<string, string> _files = new(StringComparer.OrdinalIgnoreCase);
        public bool Fail { get; set; }

        private static string Key(string output, string customer) => output.Trim() + "|" + customer.Trim();

        public string? Json(string output, string customer) => _files.GetValueOrDefault(Key(output, customer));

        public void Put(string output, CustomerProfile profile) => _files[Key(output, profile.Customer)] = profile.ToJson();

        public IReadOnlyList<string> Customers(string outputRoot) =>
            _files.Keys.Where(k => k.StartsWith(outputRoot.Trim() + "|", StringComparison.OrdinalIgnoreCase)).Select(k => k.Split('|')[1]).ToList();

        public CustomerProfile? Load(string outputRoot, string customer)
        {
            if (Fail) throw new IOException("ZZZ QA: storage not reachable");
            return Json(outputRoot, customer) is { } json ? JsonSerializer.Deserialize<CustomerProfile>(json, RunStore.Json) : null;
        }

        public CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change)
        {
            var before = Load(outputRoot, customer);
            var profile = Load(outputRoot, customer) ?? new CustomerProfile { Customer = customer.Trim() };
            change(profile);
            _files[Key(outputRoot, customer)] = profile.ToJson();
            return before;
        }
    }

    // Local (the network path protection rejects a non-existent drive), nothing is created: the profiles are fake.
    private static readonly string FakeOutput = Path.Combine(Path.GetTempPath(), "ZZZ QA Output (fake only)");

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) CreateWith(ICustomerProfiles profiles, string? output = null, ICustomerVaults? vaults = null)
    {
        var engine = new FakeEngine();
        var shell = new FakeShell();
        var vm = new WizardViewModel(engine, shell, a => new SyncProgress<RunEvent>(a), t => new SyncProgress<Target>(t), profiles, vaults ?? new FakeVaults())
        {
            Customer = "ZZZ QA Customer",
            RangesText = "10.0.0.0/24",
            OutputDirectory = output ?? FakeOutput,
        };
        return (vm, engine, shell);
    }

    [Fact]
    public async Task Profile_fills_project_fields_only_on_request()
    {
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Customer",
            Ranges = ["192.0.2.0/24"],
            Exclusions = ["192.0.2.99"],
            ManualTargets = ["srv-zzzqa"],
            UseDiscovery = false,
            NetworkDevices = [new NetworkDeviceEntry("192.0.2.1", "fortigate")],
            Parallelism = 3,
            ConnectionTimeoutSeconds = 12,
            Ups = new UpsThresholds { RuntimeMinutes = 7 },
            Map = new NetworkMapSettings { UplinkMacs = 9 },
        });
        var (vm, _, _) = CreateWith(profiles);
        vm.SnmpCapture = SnmpCaptureOption.Options[1];
        vm.LinuxSudo = true;
        await vm.RefreshCustomersCommand.ExecuteAsync(null);
        Assert.Equal(["ZZZ QA Customer"], vm.KnownCustomers);

        // Counter-check: without "Load profile" what was typed stays.
        Assert.Equal("10.0.0.0/24", vm.RangesText);
        Assert.False(vm.HasProfile);

        await vm.LoadProfileCommand.ExecuteAsync(null);

        Assert.True(vm.HasProfile);
        Assert.Equal("192.0.2.0/24", vm.RangesText);
        Assert.Equal("192.0.2.99", vm.ExclusionsText);
        Assert.Equal("srv-zzzqa", vm.ManualTargetsText);
        Assert.False(vm.UseDiscovery);
        Assert.Equal("192.0.2.1=fortigate", vm.NetworkDevicesText);
        Assert.Equal(3, vm.Parallelism);
        Assert.Equal(12, vm.ConnectionTimeoutSeconds);
        Assert.Equal(7, vm.UpsRuntimeMinutes);
        Assert.Equal(9, vm.UplinkMacs);
        Assert.Contains("Profile loaded", vm.ProfileStatus);
        Assert.Contains("1 target range, 1 exclusion, 1 manually added system, 1 entry under \"Advanced\"", vm.ProfileStatus);
        Assert.True(vm.AdvancedExpanded); // adopted device list should be visible
        // Apply only per run: stay as chosen.
        Assert.Equal(SnmpCaptureOption.Options[1], vm.SnmpCapture);
        Assert.True(vm.LinuxSudo);

        // Different customer: the profile no longer belongs to it.
        vm.Customer = "ZZZ QA Other";
        Assert.False(vm.HasProfile);
    }

    [Fact]
    public async Task Missing_or_unreadable_profile_changes_nothing()
    {
        var profiles = new FakeProfiles();
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.Contains("no profile for this customer yet", vm.ProfileStatus);
        profiles.Fail = true;
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.Contains("not readable", vm.ProfileStatus);
        Assert.Equal("10.0.0.0/24", vm.RangesText);
        Assert.False(vm.HasProfile);
    }

    [Fact]
    public async Task Run_start_saves_the_profile_without_secrets()
    {
        var profiles = new FakeProfiles();
        var (vm, engine, _) = CreateWith(profiles);
        vm.ManualTargetsText = "10.0.0.5 10.0.0.6";
        vm.UseDiscovery = false;
        vm.NewUserName = @"ZZZQA\admin";
        await GoToTargets(vm);
        vm.AddCredential(Secret("ZZZ-SECRET-PASSWORD"));
        vm.Targets.Single(t => t.Address == "10.0.0.6").Selected = false;
        var platform = PlatformOption.Options[1];
        vm.Targets.Single(t => t.Address == "10.0.0.5").Platform = platform;

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(WizardStep.Result, vm.Step);
        var json = profiles.Json(FakeOutput, "ZZZ QA Customer")!;
        Assert.DoesNotContain("ZZZ-SECRET", json);
        Assert.Contains(@"ZZZQA\\admin", json); // Positive control of the search
        var saved = profiles.Load(FakeOutput, "ZZZ QA Customer")!;
        Assert.Equal(["10.0.0.0/24"], saved.Ranges);
        Assert.Equal(["10.0.0.5", "10.0.0.6"], saved.ManualTargets);
        Assert.False(saved.UseDiscovery);
        Assert.Equal(["10.0.0.6"], saved.Deselected);
        Assert.Equal(new NetworkDeviceEntry("10.0.0.5", platform.Id!), saved.DevicePlatforms.Single());
        Assert.Equal(@"ZZZQA\admin", saved.Credentials.Single().UserName);
        var entry = saved.Runs.Single();
        Assert.Equal(engine.LastRun!.RunId, entry.RunId);
        Assert.Equal(engine.LastRun.Started, entry.Started);
        Assert.Contains("Customer profile created", vm.ProfileSaveNote);

        // Second run without credential profile: the note names the change, both runs are in the list.
        vm.NewRunCommand.Execute(null);
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Contains("Credential profiles", vm.ProfileSaveNote);
        Assert.DoesNotContain("Target ranges", vm.ProfileSaveNote);
        saved = profiles.Load(FakeOutput, "ZZZ QA Customer")!;
        Assert.Equal(2, saved.Runs.Count);
        Assert.Equal(engine.LastRun.RunId, saved.Runs[0].RunId); // most recent first
    }

    [Fact]
    public async Task Devices_added_in_the_device_list_go_into_the_profile()
    {
        var profiles = new FakeProfiles();
        var (vm, _, _) = CreateWith(profiles);
        vm.ManualTargetsText = "10.0.0.5";
        vm.UseDiscovery = false;
        await GoToTargets(vm);
        // Already known (written differently) and new: only the new one is added, nothing twice.
        vm.AddTargetText = " 10.0.0.5 srv-zzzqa";
        vm.AddTargetCommand.Execute(null);
        Assert.Contains(vm.Targets, t => t.Address == "srv-zzzqa");

        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.5", "srv-zzzqa"], profiles.Load(FakeOutput, "ZZZ QA Customer")!.ManualTargets);

        // Second run in the same session: the device is in the list again and stays in the profile.
        vm.NewRunCommand.Execute(null);
        await GoToTargets(vm);
        Assert.Contains(vm.Targets, t => t.Address == "srv-zzzqa");
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.5", "srv-zzzqa"], profiles.Load(FakeOutput, "ZZZ QA Customer")!.ManualTargets);
    }

    [Fact]
    public async Task Only_deselections_by_the_technician_go_into_the_profile()
    {
        var profiles = new FakeProfiles();
        var (vm, engine, _) = CreateWith(profiles);
        // Linux without a matching profile: automatically not ticked (no access), but not deselected by the technician.
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.10"), WindowsServer("10.0.0.11"), LinuxServer("10.0.0.20")]);
        await GoToTargets(vm);
        Assert.False(vm.Targets.Single(t => t.Address == "10.0.0.20").Selected);
        vm.Targets.Single(t => t.Address == "10.0.0.11").Selected = false;

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(["10.0.0.11"], profiles.Load(FakeOutput, "ZZZ QA Customer")!.Deselected);
        // The run itself still gets all unread ones (for the comparison).
        Assert.Equal(["10.0.0.11", "10.0.0.20"], engine.LastRun!.Deselected!.Order());
    }

    [Fact]
    public async Task Manually_added_device_stays_selected_despite_profile_deselection()
    {
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Customer", Ranges = ["10.0.0.0/24"], ManualTargets = ["10.0.0.5"], UseDiscovery = false,
            Deselected = ["10.0.0.5", "10.0.0.6"],
        });
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await GoToTargets(vm);
        Assert.True(vm.Targets.Single(t => t.Address == "10.0.0.5").Selected);
        // Counter-check: added by hand in the Devices step, also selected; deselection only affects discovered devices (see
        // above).
        vm.AddTargetText = "10.0.0.6";
        vm.AddTargetCommand.Execute(null);
        Assert.True(vm.Targets.Single(t => t.Address == "10.0.0.6").Selected);
    }

    [Fact]
    public async Task Profile_failure_does_not_stop_the_run()
    {
        var profiles = new FakeProfiles { Fail = true };
        var (vm, engine, _) = CreateWith(profiles);
        vm.ManualTargetsText = "10.0.0.5";
        vm.UseDiscovery = false;
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.True(engine.LastRun!.ReportWritten);
        Assert.NotNull(engine.LastRun.CollectedTargets);
        Assert.Contains("Customer profile not saved", vm.ProfileSaveNote);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Profile_suggests_platform_and_deselection_and_marks_new_devices(bool load)
    {
        var platform = PlatformOption.Options[1];
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Customer",
            Ranges = ["10.0.0.0/24"],
            DevicePlatforms = [new NetworkDeviceEntry("10.0.0.10", platform.Id!)],
            Deselected = ["10.0.0.11"],
            KnownTargets = ["10.0.0.10", "10.0.0.11"],
        });
        var (vm, engine, _) = CreateWith(profiles);
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.10"), WindowsServer("10.0.0.11"), WindowsServer("10.0.0.12")]);
        if (load) await vm.LoadProfileCommand.ExecuteAsync(null);

        await GoToTargets(vm);
        vm.NewUserName = @"ZZZQA\admin";
        vm.AddCredential(Secret("secret-zzz")); // re-evaluates all rows: the deselection stays anyway

        var t10 = vm.Targets.Single(t => t.Address == "10.0.0.10");
        var t11 = vm.Targets.Single(t => t.Address == "10.0.0.11");
        var t12 = vm.Targets.Single(t => t.Address == "10.0.0.12");
        Assert.True(t12.Selected);
        if (load)
        {
            Assert.Equal(platform, t10.Platform);
            Assert.False(t11.Selected);
            Assert.True(t12.IsNew);
            Assert.False(t10.IsNew);
            // Suggestions are marked in the row.
            Assert.Equal("Platform from profile", t10.ProfileNote);
            Assert.Equal("deselected according to profile", t11.ProfileNote);
            Assert.Equal("new", t12.ProfileNote);
        }
        else
        {
            // Counter-check without a loaded profile: as before.
            Assert.Equal(PlatformOption.Automatic, t10.Platform);
            Assert.True(t11.Selected);
            Assert.False(t12.IsNew);
            Assert.All(vm.Targets, t => Assert.Equal("", t.ProfileNote));
        }
    }

    [Fact]
    public async Task Saved_credential_fills_the_form_and_a_bound_one_needs_marked_devices()
    {
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Customer",
            Ranges = ["10.0.0.0/24"],
            ManualTargets = ["10.0.0.5", "10.0.0.6"],
            UseDiscovery = false,
            Credentials =
            [
                new SavedCredential("Switches", CredentialKind.SnmpV3, "zzzqa-snmp", CredentialPurpose.Network, SnmpAuthProtocol.Sha512, SnmpPrivProtocol.Aes256, null, null),
                new SavedCredential("Server 5 only", CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, ["10.0.0.5"]),
            ],
        });
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await GoToTargets(vm);
        Assert.True(vm.HasSavedCredentials);
        Assert.Empty(vm.Credentials); // Templates are not profiles: without a password nothing is attempted

        vm.ApplySavedCredentialCommand.Execute(vm.SavedCredentials[0]);
        Assert.Equal(CredentialKind.SnmpV3, vm.NewKind.Value);
        Assert.Equal("Switches", vm.NewProfileName);
        Assert.Equal("zzzqa-snmp", vm.NewUserName);
        Assert.Equal(SnmpAuthProtocol.Sha512, vm.NewSnmpAuth.Value);
        Assert.Equal(SnmpPrivProtocol.Aes256, vm.NewSnmpPriv.Value);
        Assert.False(vm.NewOnlyMarked);

        vm.ApplySavedCredentialCommand.Execute(vm.SavedCredentials[1]);
        Assert.Equal(CredentialKind.UserPassword, vm.NewKind.Value);
        Assert.True(vm.NewOnlyMarked);
        Assert.Contains("10.0.0.5", vm.CredentialTemplateNote);
        // Not silently bound to the same address: without a mark no profile.
        Assert.False(vm.AddCredential(Secret("secret-zzz")));
        Assert.Contains("No devices marked", vm.Error);
        // Positive control: marked, it works.
        vm.Targets.Single(t => t.Address == "10.0.0.5").IsMarked = true;
        Assert.True(vm.AddCredential(Secret("secret-zzz")));
        Assert.Equal(["10.0.0.5"], vm.Credentials.Single().Profile.RestrictTo!);
    }

    // ---------- Run list (real folders) ----------

    private static readonly DateTimeOffset RunA = new(2026, 5, 4, 9, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset RunB = new(2026, 5, 11, 9, 0, 0, TimeSpan.FromHours(2));

    private static string MakeRun(string dir, DateTimeOffset started, Guid id, string customer = "ZZZ QA Customer")
    {
        Directory.CreateDirectory(Path.Combine(dir, "raw", "srv"));
        File.WriteAllText(Path.Combine(dir, "run.json"), JsonSerializer.Serialize(new RunInfo(customer, started, id), RunStore.Json));
        File.WriteAllText(Path.Combine(dir, "raw", "srv", "windows.json"), "{}");
        return dir;
    }

    private sealed class TempDir : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "itdoku-wizprofile-" + Guid.NewGuid().ToString("N"));
        public TempDir() => Directory.CreateDirectory(Path);
        public void Dispose()
        {
            if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true);
        }
    }

    [Fact]
    public async Task Run_path_is_corrected_only_to_the_same_run()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Output");
        var customerDir = RunStore.CustomerDirectory(output, "ZZZ QA Customer");
        var idA = Guid.NewGuid();
        var idB = Guid.NewGuid();
        var dirA = MakeRun(Path.Combine(customerDir, "2026-05-04_090000"), RunA, idA);
        var dirB = MakeRun(Path.Combine(tmp.Path, "Archive", "2026-05-11_090000"), RunB, idB);
        // In the profile, B is still at the old location in the customer folder.
        CustomerProfiles.Update(output, "ZZZ QA Customer", p => p.Runs = [new RunEntry(idB, RunB, "2026-05-11_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);

        Assert.Equal(2, vm.ProfileRuns.Count); // A is added from the customer folder
        var b = vm.ProfileRuns.Single(r => r.Entry.RunId == idB);
        Assert.True(b.Missing);
        Assert.True(vm.ProfileRuns.Single(r => r.Entry.RunId == idA).Found);
        await vm.OpenProfileRunCommand.ExecuteAsync(b);
        Assert.Empty(shell.Opened); // missing: open nothing

        // Counter-check: the folder of another run is not adopted.
        var before = File.ReadAllText(CustomerProfiles.PathIn(customerDir));
        shell.PickedFolder = dirA;
        await vm.CorrectRunPathCommand.ExecuteAsync(b);
        Assert.Contains("Nothing changed", vm.ProfileStatus);
        Assert.Equal(before, File.ReadAllText(CustomerProfiles.PathIn(customerDir)));

        shell.PickedFolder = dirB;
        await vm.CorrectRunPathCommand.ExecuteAsync(b);
        Assert.Contains("corrected", vm.ProfileStatus);
        b = vm.ProfileRuns.Single(r => r.Entry.RunId == idB);
        Assert.True(b.Found);
        Assert.Equal(Path.GetFullPath(dirB), CustomerProfiles.Load(output, "ZZZ QA Customer")!.Runs.Single(r => r.RunId == idB).Path);
        // Outside the customer folder only after confirmation.
        shell.ConfirmAnswer = false;
        await vm.OpenProfileRunCommand.ExecuteAsync(b);
        Assert.Empty(shell.Opened);
        shell.ConfirmAnswer = true;
        await vm.OpenProfileRunCommand.ExecuteAsync(b);
        Assert.Equal([Path.GetFullPath(dirB)], shell.Opened);
        Assert.Contains(Path.GetFullPath(dirB), shell.Confirmations.Last());
    }

    [Fact]
    public async Task Missing_runs_are_found_in_a_storage_location()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Output");
        var archive = Path.Combine(tmp.Path, "Archive");
        var id = Guid.NewGuid();
        var moved = MakeRun(Path.Combine(archive, "ZZZ QA Customer", "2026-05-11_090000"), RunB, id);
        CustomerProfiles.Update(output, "ZZZ QA Customer", p => p.Runs = [new RunEntry(id, RunB, "2026-05-11_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.True(vm.ProfileRuns.Single().Missing);

        // Network share as storage location: rejected, nothing saved.
        shell.PickedFolder = @"\\192.0.2.10\archive";
        await vm.AddRunLocationCommand.ExecuteAsync(null);
        Assert.Contains("network shares", vm.ProfileStatus);
        Assert.Empty(vm.RunLocations);
        Assert.Empty(CustomerProfiles.Load(output, "ZZZ QA Customer")!.RunLocations);

        // Counter-check: not found without a storage location.
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("not found", vm.ProfileStatus);
        Assert.True(vm.ProfileRuns.Single().Missing);

        shell.PickedFolder = archive;
        await vm.AddRunLocationCommand.ExecuteAsync(null);
        Assert.Equal([Path.GetFullPath(archive)], vm.RunLocations);
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("1 of 1", vm.ProfileStatus);
        Assert.True(vm.ProfileRuns.Single().Found);
        Assert.Equal(Path.GetFullPath(moved), vm.ProfileRuns.Single().FullPath);
    }

    [Fact]
    public async Task Network_run_paths_in_the_profile_are_shown_but_never_checked()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Output");
        var unc = new RunEntry(Guid.NewGuid(), RunB, @"\\192.0.2.10\archive\2026-05-11_090000");
        CustomerProfiles.Update(output, "ZZZ QA Customer", p =>
        {
            p.Runs = [unc];
            p.RunLocations = [@"\\192.0.2.10\archive"];
        });
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);

        var item = vm.ProfileRuns.Single();
        Assert.True(item.Remote);
        Assert.Equal("on the network, not checked", item.State);
        await vm.OpenProfileRunCommand.ExecuteAsync(item);
        Assert.Empty(shell.Opened);
        Assert.Empty(shell.Confirmations);
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("not found", vm.ProfileStatus);
        shell.PickedFolder = @"\\192.0.2.10\archive\2026-05-11_090000";
        await vm.CorrectRunPathCommand.ExecuteAsync(item);
        Assert.Contains("network shares", vm.ProfileStatus);
    }

    [Fact]
    public async Task Removing_a_run_changes_only_the_list()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Output");
        var customerDir = RunStore.CustomerDirectory(output, "ZZZ QA Customer");
        var idA = Guid.NewGuid();
        var dirA = MakeRun(Path.Combine(customerDir, "2026-05-04_090000"), RunA, idA);
        var gone = new RunEntry(Guid.NewGuid(), RunB, @"Z:\does-not-exist\2026-05-11_090000");
        CustomerProfiles.Update(output, "ZZZ QA Customer", p => p.Runs = [gone, new RunEntry(idA, RunA, "2026-05-04_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        var missing = vm.ProfileRuns.Single(r => r.Missing);

        shell.ConfirmAnswer = false;
        await vm.RemoveProfileRunCommand.ExecuteAsync(missing);
        Assert.Equal(2, CustomerProfiles.Load(output, "ZZZ QA Customer")!.Runs.Count);

        shell.ConfirmAnswer = true;
        await vm.RemoveProfileRunCommand.ExecuteAsync(missing);
        Assert.Equal([idA], CustomerProfiles.Load(output, "ZZZ QA Customer")!.Runs.Select(r => r.RunId));
        Assert.Single(vm.ProfileRuns);

        // A run in the customer folder would reappear anyway: do not remove, folder untouched.
        await vm.RemoveProfileRunCommand.ExecuteAsync(vm.ProfileRuns.Single());
        Assert.Contains("customer folder", vm.ProfileStatus);
        Assert.Single(CustomerProfiles.Load(output, "ZZZ QA Customer")!.Runs);
        Assert.True(File.Exists(Path.Combine(dirA, "run.json")));

        // Without raw data (e.g. canceled while saving) the run would not come back: removable.
        Directory.Delete(Path.Combine(dirA, "raw"), recursive: true);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await vm.RemoveProfileRunCommand.ExecuteAsync(vm.ProfileRuns.Single());
        Assert.Empty(CustomerProfiles.Load(output, "ZZZ QA Customer")!.Runs);
        Assert.True(File.Exists(Path.Combine(dirA, "run.json")));
    }
}
