using System.Text.Json;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Kundenprofil im Assistenten: Laden nur auf Knopfdruck, Speichern beim Laufstart ohne Geheimnisse, Vorschläge in der
/// Geräteliste, Vorlagen für Zugangsdaten und die Laufliste mit Pfadkorrektur. Testdaten anonymisiert (ZZZ QA, 10.0.0.x, 192.0.2.x).
/// </summary>
public sealed partial class WizardViewModelTests
{
    /// <summary>Profile im Speicher; schreibt nichts auf die Platte.</summary>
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
            if (Fail) throw new IOException("ZZZ QA: Ablage nicht erreichbar");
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

    // Lokal (der Schutz vor Netzwerkpfaden lehnt ein nicht vorhandenes Laufwerk ab), angelegt wird nichts: Die Profile sind gefälscht.
    private static readonly string FakeOutput = Path.Combine(Path.GetTempPath(), "ZZZ QA Ausgabe (nur Fake)");

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) CreateWith(ICustomerProfiles profiles, string? output = null, ICustomerVaults? vaults = null)
    {
        var engine = new FakeEngine();
        var shell = new FakeShell();
        var vm = new WizardViewModel(engine, shell, a => new SyncProgress<RunEvent>(a), t => new SyncProgress<Target>(t), profiles, vaults ?? new FakeVaults())
        {
            Customer = "ZZZ QA Kunde",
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
            Customer = "ZZZ QA Kunde",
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
        Assert.Equal(["ZZZ QA Kunde"], vm.KnownCustomers);

        // Gegenprobe: Ohne „Profil laden“ bleibt, was eingetippt ist.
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
        Assert.Contains("geladen", vm.ProfileStatus);
        Assert.Contains("1 Zielbereich, 1 Ausnahme, 1 System von Hand, 1 Eintrag unter „Erweitert“", vm.ProfileStatus);
        Assert.True(vm.AdvancedExpanded); // übernommene Geräteliste soll sichtbar sein
        // Gelten nur je Lauf: bleiben, wie gewählt.
        Assert.Equal(SnmpCaptureOption.Options[1], vm.SnmpCapture);
        Assert.True(vm.LinuxSudo);

        // Anderer Kunde: Das Profil gehört nicht mehr dazu.
        vm.Customer = "ZZZ QA Anderer";
        Assert.False(vm.HasProfile);
    }

    [Fact]
    public async Task Missing_or_unreadable_profile_changes_nothing()
    {
        var profiles = new FakeProfiles();
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.Contains("noch kein Profil", vm.ProfileStatus);
        profiles.Fail = true;
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.Contains("nicht lesbar", vm.ProfileStatus);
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
        vm.AddCredential(Secret("ZZZ-GEHEIM-KENNWORT"));
        vm.Targets.Single(t => t.Address == "10.0.0.6").Selected = false;
        var platform = PlatformOption.Options[1];
        vm.Targets.Single(t => t.Address == "10.0.0.5").Platform = platform;

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(WizardStep.Result, vm.Step);
        var json = profiles.Json(FakeOutput, "ZZZ QA Kunde")!;
        Assert.DoesNotContain("ZZZ-GEHEIM", json);
        Assert.Contains(@"ZZZQA\\admin", json); // Positivkontrolle der Suche
        var saved = profiles.Load(FakeOutput, "ZZZ QA Kunde")!;
        Assert.Equal(["10.0.0.0/24"], saved.Ranges);
        Assert.Equal(["10.0.0.5", "10.0.0.6"], saved.ManualTargets);
        Assert.False(saved.UseDiscovery);
        Assert.Equal(["10.0.0.6"], saved.Deselected);
        Assert.Equal(new NetworkDeviceEntry("10.0.0.5", platform.Id!), saved.DevicePlatforms.Single());
        Assert.Equal(@"ZZZQA\admin", saved.Credentials.Single().UserName);
        var entry = saved.Runs.Single();
        Assert.Equal(engine.LastRun!.RunId, entry.RunId);
        Assert.Equal(engine.LastRun.Started, entry.Started);
        Assert.Contains("angelegt", vm.ProfileSaveNote);

        // Zweiter Lauf ohne Zugangsprofil: Der Hinweis nennt die Änderung, beide Läufe stehen in der Liste.
        vm.NewRunCommand.Execute(null);
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Contains("Zugangsprofile", vm.ProfileSaveNote);
        Assert.DoesNotContain("Zielbereiche", vm.ProfileSaveNote);
        saved = profiles.Load(FakeOutput, "ZZZ QA Kunde")!;
        Assert.Equal(2, saved.Runs.Count);
        Assert.Equal(engine.LastRun.RunId, saved.Runs[0].RunId); // jüngster zuerst
    }

    [Fact]
    public async Task Devices_added_in_the_device_list_go_into_the_profile()
    {
        var profiles = new FakeProfiles();
        var (vm, _, _) = CreateWith(profiles);
        vm.ManualTargetsText = "10.0.0.5";
        vm.UseDiscovery = false;
        await GoToTargets(vm);
        // Schon bekannt (anders geschrieben) und neu: nur das neue kommt dazu, nichts doppelt.
        vm.AddTargetText = " 10.0.0.5 srv-zzzqa";
        vm.AddTargetCommand.Execute(null);
        Assert.Contains(vm.Targets, t => t.Address == "srv-zzzqa");

        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.5", "srv-zzzqa"], profiles.Load(FakeOutput, "ZZZ QA Kunde")!.ManualTargets);

        // Zweiter Lauf in derselben Sitzung: Das Gerät steht wieder in der Liste und bleibt im Profil.
        vm.NewRunCommand.Execute(null);
        await GoToTargets(vm);
        Assert.Contains(vm.Targets, t => t.Address == "srv-zzzqa");
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(["10.0.0.5", "srv-zzzqa"], profiles.Load(FakeOutput, "ZZZ QA Kunde")!.ManualTargets);
    }

    [Fact]
    public async Task Only_deselections_by_the_technician_go_into_the_profile()
    {
        var profiles = new FakeProfiles();
        var (vm, engine, _) = CreateWith(profiles);
        // Linux ohne passendes Profil: automatisch nicht angehakt (kein Zugang), aber nicht vom Techniker abgewählt.
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.10"), WindowsServer("10.0.0.11"), LinuxServer("10.0.0.20")]);
        await GoToTargets(vm);
        Assert.False(vm.Targets.Single(t => t.Address == "10.0.0.20").Selected);
        vm.Targets.Single(t => t.Address == "10.0.0.11").Selected = false;

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(["10.0.0.11"], profiles.Load(FakeOutput, "ZZZ QA Kunde")!.Deselected);
        // Der Lauf selbst bekommt weiter alle nicht gelesenen (für den Vergleich).
        Assert.Equal(["10.0.0.11", "10.0.0.20"], engine.LastRun!.Deselected!.Order());
    }

    [Fact]
    public async Task Manually_added_device_stays_selected_despite_profile_deselection()
    {
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Kunde", Ranges = ["10.0.0.0/24"], ManualTargets = ["10.0.0.5"], UseDiscovery = false,
            Deselected = ["10.0.0.5", "10.0.0.6"],
        });
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await GoToTargets(vm);
        Assert.True(vm.Targets.Single(t => t.Address == "10.0.0.5").Selected);
        // Gegenprobe: im Schritt Geräte von Hand ergänzt ebenso ausgewählt; die Abwahl wirkt nur auf gefundene Geräte (siehe oben).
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
        Assert.Contains("nicht gespeichert", vm.ProfileSaveNote);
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
            Customer = "ZZZ QA Kunde",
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
        vm.AddCredential(Secret("geheim")); // bewertet alle Zeilen neu: Die Abwahl bleibt trotzdem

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
            // Vorschläge sind in der Zeile gekennzeichnet.
            Assert.Equal("Plattform aus Profil", t10.ProfileNote);
            Assert.Equal("abgewählt laut Profil", t11.ProfileNote);
            Assert.Equal("neu", t12.ProfileNote);
        }
        else
        {
            // Gegenprobe ohne geladenes Profil: wie bisher.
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
            Customer = "ZZZ QA Kunde",
            Ranges = ["10.0.0.0/24"],
            ManualTargets = ["10.0.0.5", "10.0.0.6"],
            UseDiscovery = false,
            Credentials =
            [
                new SavedCredential("Switches", CredentialKind.SnmpV3, "zzzqa-snmp", CredentialPurpose.Network, SnmpAuthProtocol.Sha512, SnmpPrivProtocol.Aes256, null, null),
                new SavedCredential("Nur Server 5", CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, ["10.0.0.5"]),
            ],
        });
        var (vm, _, _) = CreateWith(profiles);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await GoToTargets(vm);
        Assert.True(vm.HasSavedCredentials);
        Assert.Empty(vm.Credentials); // Vorlagen sind keine Profile: ohne Kennwort wird nichts versucht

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
        // Nicht still an dieselbe Adresse gebunden: Ohne Markierung kein Profil.
        Assert.False(vm.AddCredential(Secret("geheim")));
        Assert.Contains("Keine Geräte markiert", vm.Error);
        // Positivkontrolle: markiert geht es.
        vm.Targets.Single(t => t.Address == "10.0.0.5").IsMarked = true;
        Assert.True(vm.AddCredential(Secret("geheim")));
        Assert.Equal(["10.0.0.5"], vm.Credentials.Single().Profile.RestrictTo!);
    }

    // ---------- Laufliste (echte Ordner) ----------

    private static readonly DateTimeOffset RunA = new(2026, 5, 4, 9, 0, 0, TimeSpan.FromHours(2));
    private static readonly DateTimeOffset RunB = new(2026, 5, 11, 9, 0, 0, TimeSpan.FromHours(2));

    private static string MakeRun(string dir, DateTimeOffset started, Guid id, string customer = "ZZZ QA Kunde")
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
        var output = Path.Combine(tmp.Path, "Ausgabe");
        var customerDir = RunStore.CustomerDirectory(output, "ZZZ QA Kunde");
        var idA = Guid.NewGuid();
        var idB = Guid.NewGuid();
        var dirA = MakeRun(Path.Combine(customerDir, "2026-05-04_090000"), RunA, idA);
        var dirB = MakeRun(Path.Combine(tmp.Path, "Archiv", "2026-05-11_090000"), RunB, idB);
        // Im Profil steht B noch am alten Ort im Kundenordner.
        CustomerProfiles.Update(output, "ZZZ QA Kunde", p => p.Runs = [new RunEntry(idB, RunB, "2026-05-11_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);

        Assert.Equal(2, vm.ProfileRuns.Count); // A kommt aus dem Kundenordner dazu
        var b = vm.ProfileRuns.Single(r => r.Entry.RunId == idB);
        Assert.True(b.Missing);
        Assert.True(vm.ProfileRuns.Single(r => r.Entry.RunId == idA).Found);
        await vm.OpenProfileRunCommand.ExecuteAsync(b);
        Assert.Empty(shell.Opened); // fehlt: nichts öffnen

        // Gegenprobe: Ordner eines anderen Laufs wird nicht übernommen.
        var before = File.ReadAllText(CustomerProfiles.PathIn(customerDir));
        shell.PickedFolder = dirA;
        await vm.CorrectRunPathCommand.ExecuteAsync(b);
        Assert.Contains("Nichts geändert", vm.ProfileStatus);
        Assert.Equal(before, File.ReadAllText(CustomerProfiles.PathIn(customerDir)));

        shell.PickedFolder = dirB;
        await vm.CorrectRunPathCommand.ExecuteAsync(b);
        Assert.Contains("korrigiert", vm.ProfileStatus);
        b = vm.ProfileRuns.Single(r => r.Entry.RunId == idB);
        Assert.True(b.Found);
        Assert.Equal(Path.GetFullPath(dirB), CustomerProfiles.Load(output, "ZZZ QA Kunde")!.Runs.Single(r => r.RunId == idB).Path);
        // Außerhalb des Kundenordners nur nach Rückfrage.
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
        var output = Path.Combine(tmp.Path, "Ausgabe");
        var archive = Path.Combine(tmp.Path, "Archiv");
        var id = Guid.NewGuid();
        var moved = MakeRun(Path.Combine(archive, "ZZZ QA Kunde", "2026-05-11_090000"), RunB, id);
        CustomerProfiles.Update(output, "ZZZ QA Kunde", p => p.Runs = [new RunEntry(id, RunB, "2026-05-11_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.True(vm.ProfileRuns.Single().Missing);

        // Netzwerkfreigabe als Ablageort: abgelehnt, nichts gespeichert.
        shell.PickedFolder = @"\\192.0.2.10\archiv";
        await vm.AddRunLocationCommand.ExecuteAsync(null);
        Assert.Contains("Netzwerk", vm.ProfileStatus);
        Assert.Empty(vm.RunLocations);
        Assert.Empty(CustomerProfiles.Load(output, "ZZZ QA Kunde")!.RunLocations);

        // Gegenprobe: ohne Ablageort nicht gefunden.
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("nicht gefunden", vm.ProfileStatus);
        Assert.True(vm.ProfileRuns.Single().Missing);

        shell.PickedFolder = archive;
        await vm.AddRunLocationCommand.ExecuteAsync(null);
        Assert.Equal([Path.GetFullPath(archive)], vm.RunLocations);
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("1 von 1", vm.ProfileStatus);
        Assert.True(vm.ProfileRuns.Single().Found);
        Assert.Equal(Path.GetFullPath(moved), vm.ProfileRuns.Single().FullPath);
    }

    [Fact]
    public async Task Network_run_paths_in_the_profile_are_shown_but_never_checked()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Ausgabe");
        var unc = new RunEntry(Guid.NewGuid(), RunB, @"\\192.0.2.10\archiv\2026-05-11_090000");
        CustomerProfiles.Update(output, "ZZZ QA Kunde", p =>
        {
            p.Runs = [unc];
            p.RunLocations = [@"\\192.0.2.10\archiv"];
        });
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);

        var item = vm.ProfileRuns.Single();
        Assert.True(item.Remote);
        Assert.Equal("im Netzwerk, nicht geprüft", item.State);
        await vm.OpenProfileRunCommand.ExecuteAsync(item);
        Assert.Empty(shell.Opened);
        Assert.Empty(shell.Confirmations);
        await vm.SearchMissingRunsCommand.ExecuteAsync(null);
        Assert.Contains("nicht gefunden", vm.ProfileStatus);
        shell.PickedFolder = @"\\192.0.2.10\archiv\2026-05-11_090000";
        await vm.CorrectRunPathCommand.ExecuteAsync(item);
        Assert.Contains("Netzwerkfreigaben", vm.ProfileStatus);
    }

    [Fact]
    public async Task Removing_a_run_changes_only_the_list()
    {
        using var tmp = new TempDir();
        var output = Path.Combine(tmp.Path, "Ausgabe");
        var customerDir = RunStore.CustomerDirectory(output, "ZZZ QA Kunde");
        var idA = Guid.NewGuid();
        var dirA = MakeRun(Path.Combine(customerDir, "2026-05-04_090000"), RunA, idA);
        var gone = new RunEntry(Guid.NewGuid(), RunB, @"Z:\gibt-es-nicht\2026-05-11_090000");
        CustomerProfiles.Update(output, "ZZZ QA Kunde", p => p.Runs = [gone, new RunEntry(idA, RunA, "2026-05-04_090000")]);
        var (vm, _, shell) = CreateWith(new FileCustomerProfiles(), output);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        var missing = vm.ProfileRuns.Single(r => r.Missing);

        shell.ConfirmAnswer = false;
        await vm.RemoveProfileRunCommand.ExecuteAsync(missing);
        Assert.Equal(2, CustomerProfiles.Load(output, "ZZZ QA Kunde")!.Runs.Count);

        shell.ConfirmAnswer = true;
        await vm.RemoveProfileRunCommand.ExecuteAsync(missing);
        Assert.Equal([idA], CustomerProfiles.Load(output, "ZZZ QA Kunde")!.Runs.Select(r => r.RunId));
        Assert.Single(vm.ProfileRuns);

        // Ein Lauf im Kundenordner erschiene ohnehin wieder: nicht entfernen, Ordner unberührt.
        await vm.RemoveProfileRunCommand.ExecuteAsync(vm.ProfileRuns.Single());
        Assert.Contains("Kundenordner", vm.ProfileStatus);
        Assert.Single(CustomerProfiles.Load(output, "ZZZ QA Kunde")!.Runs);
        Assert.True(File.Exists(Path.Combine(dirA, "run.json")));

        // Ohne Rohdaten (z. B. beim Speichern abgebrochen) käme der Lauf nicht wieder: entfernbar.
        Directory.Delete(Path.Combine(dirA, "raw"), recursive: true);
        await vm.LoadProfileCommand.ExecuteAsync(null);
        await vm.RemoveProfileRunCommand.ExecuteAsync(vm.ProfileRuns.Single());
        Assert.Empty(CustomerProfiles.Load(output, "ZZZ QA Kunde")!.Runs);
        Assert.True(File.Exists(Path.Combine(dirA, "run.json")));
    }
}
