using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>
/// Customer profile (customer.json in the customer folder): load project details, save at run start, find earlier runs again.
/// Loading only at the press of a button so that nothing typed is overwritten; passwords are never in the profile.
/// </summary>
public sealed partial class WizardViewModel
{
    private readonly ICustomerProfiles _profiles;
    private CustomerProfile? _profile;
    /// <summary>Output folder and customer that <see cref="_profile"/> belongs to.</summary>
    private (string Output, string Customer)? _profileKey;
    private int _customerListGeneration;
    private int _profileRunsGeneration;

    /// <summary>Customers with a profile in the output folder (selection in the "Customer" field).</summary>
    public ObservableCollection<string> KnownCustomers { get; } = [];
    public ObservableCollection<ProfileRunItem> ProfileRuns { get; } = [];
    public ObservableCollection<string> RunLocations { get; } = [];
    public ObservableCollection<SavedCredentialItem> SavedCredentials { get; } = [];

    public bool HasProfile => _profile is not null;
    public bool HasSavedCredentials => SavedCredentials.Count > 0;

    /// <summary>Message about the profile in step 1 (loaded, not readable, path corrected …).</summary>
    [ObservableProperty] public partial string ProfileStatus { get; set; } = "";
    /// <summary>What went into the profile at run start (Result step).</summary>
    [ObservableProperty] public partial string ProfileSaveNote { get; set; } = "";
    /// <summary>Hint after applying a template in the credentials area.</summary>
    [ObservableProperty] public partial string CredentialTemplateNote { get; set; } = "";

    // ---------- Customer list and loading ----------

    [RelayCommand]
    private async Task RefreshCustomersAsync()
    {
        var output = OutputDirectory.Trim();
        var generation = ++_customerListGeneration;
        IReadOnlyList<string> names;
        try
        {
            // Do not contact a share on every keystroke (logon, even with a half-typed name); loading works via the button.
            names = output.Length == 0 || !LocalPaths.IsLocal(output) ? [] : await Task.Run(() => _profiles.Customers(output));
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            names = [];
        }
        // Different output folder in the meantime: the older answer must not overwrite the newer one.
        if (generation != _customerListGeneration || KnownCustomers.SequenceEqual(names)) return;
        // The editable selection clears its text when the selected item disappears: restore the customer afterwards.
        var customer = Customer;
        KnownCustomers.Clear();
        foreach (var name in names) KnownCustomers.Add(name);
        if (Customer != customer) Customer = customer;
    }

    [RelayCommand]
    private async Task LoadProfileAsync()
    {
        var customer = Customer.Trim();
        var output = OutputDirectory.Trim();
        if (customer.Length == 0 || output.Length == 0)
        {
            ProfileStatus = Tr("Enter customer and output folder first.");
            return;
        }
        CustomerProfile? profile;
        try
        {
            profile = await Task.Run(() => _profiles.Load(output, customer));
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ProfileStatus = Tr($"Customer profile not readable: {ex.Message}");
            return;
        }
        if (!IsCurrent(output, customer)) return;
        if (profile is null)
        {
            ProfileStatus = Tr("There is no profile for this customer yet. It is created when the first run starts.");
            return;
        }
        // The document should be comparable with the earlier runs of this customer.
        SelectLanguage(profile.Language);
        ApplyProfile(profile);
        SetProfile(profile, output, customer);
        ProfileStatus = Tr($"{(profile.Saved is { } saved ? Tr($"Profile loaded (saved on {saved.ToLocalTime().ToString(Texts.DateTimeFormat, Texts.Culture)}). ") : Tr("Profile loaded. ")) + LoadedSummary(profile)} "
                           + $"Re-enter passwords and keys in the Devices step.");
        // What was applied under "Advanced" should be visible (platforms determine where credentials go).
        if (profile.NetworkDevices.Count > 0) AdvancedExpanded = true;
        await ReloadProfileRunsAsync();
    }

    /// <summary>"Advanced" expanded in step 1.</summary>
    [ObservableProperty] public partial bool AdvancedExpanded { get; set; }

    /// <summary>What was applied, in numbers: a row far down in a long list would otherwise hardly be noticed.</summary>
    private static string LoadedSummary(CustomerProfile p)
    {
        var parts = new List<string> { Count(p.Ranges.Count, Tr("target range"), Tr("target ranges")), Count(p.Exclusions.Count, Tr("exclusion"), Tr("exclusions")) };
        if (p.ManualTargets.Count > 0) parts.Add(Count(p.ManualTargets.Count, Tr("manually added system"), Tr("manually added systems")));
        if (p.NetworkDevices.Count > 0) parts.Add(Count(p.NetworkDevices.Count, Tr("entry under \"Advanced\""), Tr("entries under \"Advanced\"")));
        if (p.DnsServers.Count > 0) parts.Add(Count(p.DnsServers.Count, Tr("DNS server"), Tr("DNS servers")));
        var text = Tr($"Applied: {string.Join(", ", parts)}.");
        var suggested = new List<string>();
        if (p.DevicePlatforms.Count > 0) suggested.Add(Count(p.DevicePlatforms.Count, Tr("platform"), Tr("platforms")));
        if (p.Deselected.Count > 0) suggested.Add(Count(p.Deselected.Count, Tr("deselection"), Tr("deselections")));
        return suggested.Count == 0 ? text : Tr($"{text} Suggested in the Devices step and marked there: "
                                                + $"{string.Join(", ", suggested)}.");
    }

    private static string Count(int n, string one, string many) => $"{n} {(n == 1 ? one : many)}";

    /// <summary>Project details from the profile; SNMP capture and sudo stay as they are (apply only per run).</summary>
    private void ApplyProfile(CustomerProfile p)
    {
        RangesText = string.Join(Environment.NewLine, p.Ranges);
        ExclusionsText = string.Join(Environment.NewLine, p.Exclusions);
        ManualTargetsText = string.Join(Environment.NewLine, p.ManualTargets);
        UseDiscovery = p.UseDiscovery;
        NetworkDevicesText = string.Join(Environment.NewLine, p.NetworkDevices.Select(e => $"{e.Address}={e.Platform}"));
        DnsServersText = string.Join(Environment.NewLine, p.DnsServers);
        Parallelism = p.Parallelism;
        ConnectionTimeoutSeconds = p.ConnectionTimeoutSeconds;
        CollectorTimeoutMinutes = p.CollectorTimeoutMinutes;
        UpsRuntimeMinutes = p.Ups.RuntimeMinutes;
        UpsLoadPercent = p.Ups.LoadPercent;
        UpsBatteryAgeYears = p.Ups.BatteryAgeYears;
        UplinkMacs = p.Map.UplinkMacs;
    }

    private void SetProfile(CustomerProfile profile, string output, string customer)
    {
        _profile = profile;
        _profileKey = (output, customer);
        SavedCredentials.Clear();
        foreach (var c in profile.Credentials) SavedCredentials.Add(new SavedCredentialItem(c));
        // An open vault stays open: its version of the template (with secret) continues to apply.
        foreach (var e in _vaultEntries.Values) ShowAsTemplate(e.Credential, inVault: true);
        RunLocations.Clear();
        foreach (var l in profile.RunLocations) RunLocations.Add(l);
        OnPropertyChanged(nameof(HasProfile));
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    /// <summary>Customer or output folder changed: the loaded profile no longer belongs to it.</summary>
    private void ForgetProfileIfOther()
    {
        if (_profile is null || IsCurrent(_profileKey!.Value.Output, _profileKey.Value.Customer)) return;
        _profile = null;
        _profileKey = null;
        SavedCredentials.Clear();
        ProfileRuns.Clear();
        RunLocations.Clear();
        CredentialTemplateNote = "";
        ProfileStatus = Tr("Customer or output folder changed: reload the profile if needed.");
        OnPropertyChanged(nameof(HasProfile));
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    private bool IsCurrent(string output, string customer) =>
        string.Equals(output, OutputDirectory.Trim(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(customer, Customer.Trim(), StringComparison.OrdinalIgnoreCase);

    // ---------- Device list: suggestions from the profile ----------

    /// <summary>
    /// For a new row: take over platform and deselection from the last run, mark devices the profile does not know.
    /// The deselection is a suggestion like a decision of the technician: automatic selection does not change it.
    /// </summary>
    /// <param name="manual">Entered by hand: this explicit choice does not lift a deselection from the profile.</param>
    private void ApplyProfileTo(TargetItem item, bool manual)
    {
        if (_profile is null) return;
        var notes = new List<string>();
        if (item.PlatformEditable
            && _profile.DevicePlatforms.FirstOrDefault(e => DeviceList.SameAddress(e.Address, item.Address)) is { } saved
            && PlatformOption.Options.FirstOrDefault(o => string.Equals(o.Id, saved.Platform, StringComparison.OrdinalIgnoreCase)) is { } option)
        {
            item.Platform = option;
            notes.Add(Tr("Platform from profile"));
        }
        if (!manual && _profile.Deselected.Any(a => DeviceList.SameAddress(a, item.Address)))
        {
            item.Suggest(false);
            notes.Add(Tr("deselected according to profile"));
        }
        // Without a known list (first profile) everything would otherwise be "new".
        item.IsNew = _profile.KnownTargets.Count > 0 && !_profile.KnownTargets.Any(a => DeviceList.SameAddress(a, item.Address));
        if (item.IsNew) notes.Insert(0, Tr("new"));
        // Make suggestions visible: otherwise they act silently (platform determines where credentials go).
        item.ProfileNote = string.Join(", ", notes);
    }

    // ---------- Credentials: templates ----------

    /// <summary>
    /// Fills the form with a template from the profile; the technician enters the password and adds it as usual.
    /// A template only for certain devices is not silently bound to the same addresses again: a different device may be there
    /// by now. "Marked devices only" is then preselected, the technician has to mark them.
    /// </summary>
    [RelayCommand]
    private void ApplySavedCredential(SavedCredentialItem? item)
    {
        if (item is null) return;
        var c = item.Credential;
        if (KindOption.Options.FirstOrDefault(o => o.Value == c.Kind) is not { } kind) return;
        NewKind = kind;
        NewProfileName = c.Name;
        NewUserName = c.Kind is CredentialKind.SnmpCommunity or CredentialKind.ApiKey ? "" : c.UserName ?? "";
        if (c.Kind == CredentialKind.UserPassword)
            NewPurpose = PurposeOption.Options.FirstOrDefault(o => o.Value == c.Purpose) ?? NewPurpose;
        if (c.Kind == CredentialKind.SshKey)
        {
            NewSshPurpose = PurposeOption.SshOptions.FirstOrDefault(o => o.Value == c.Purpose) ?? NewSshPurpose;
            NewKeyFile = c.KeyFile ?? "";
        }
        if (c.Kind == CredentialKind.SnmpV3)
        {
            NewSnmpAuth = SnmpAuthOption.Options.FirstOrDefault(o => o.Value == c.SnmpAuth) ?? SnmpAuthOption.Default;
            NewSnmpPriv = SnmpPrivOption.Options.FirstOrDefault(o => o.Value == c.SnmpPriv) ?? SnmpPrivOption.Default;
        }
        if (c.Kind == CredentialKind.ApiKey)
            NewKeyPlatform = KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, c.UserName, StringComparison.OrdinalIgnoreCase)) ?? NewKeyPlatform;
        if (TryApplyFromVault(item)) return;
        var secret = c.Kind switch
        {
            CredentialKind.SnmpCommunity => Tr("the community"),
            CredentialKind.ApiKey => Tr("the API key"),
            CredentialKind.ApiToken => Tr("the secret"),
            CredentialKind.SnmpV3 => Tr("the passphrases"),
            CredentialKind.SshKey => c.Purpose == CredentialPurpose.Network ? Tr("the passphrase (if needed) and, where applicable, the "
                                                                         + "enable password") : Tr("the passphrase (if needed)"),
            _ when c.Purpose == CredentialPurpose.Network => Tr("the password and, where applicable, the enable password"),
            _ => Tr("the password"),
        };
        if (c.RestrictTo is { Count: > 0 } only)
        {
            NewOnlyMarked = true;
            CredentialTemplateNote = Tr($"Template \"{c.Name}\" applied. It applied only to {string.Join(", ", only)}. Check whether "
                                        + $"the addresses still belong to the same devices, mark those in the list, then enter {secret} "
                                        + $"and add it.");
        }
        else
        {
            NewOnlyMarked = false;
            CredentialTemplateNote = Tr($"Template \"{c.Name}\" applied: enter {secret} and add it.");
        }
    }

    // ---------- Saving at run start ----------

    /// <summary>
    /// Writes project details, device selection, credential profiles without secrets and the new run into the profile. An error
    /// here does not stop the run; it appears in the result.
    /// </summary>
    private async Task SaveProfileAsync(IRunHandle run, IReadOnlyCollection<string> deselected)
    {
        var project = _project!;
        var customer = project.Customer;
        var output = project.OutputDirectory;
        var now = new CustomerProfile
        {
            Customer = customer,
            Language = Texts.Current,
            // As entered: without a range the check adds the own computer, which does not belong in the profile.
            Ranges = RunPlanning.SplitList(RangesText),
            Exclusions = RunPlanning.SplitList(ExclusionsText),
            ManualTargets = RunPlanning.SplitList(ManualTargetsText),
            UseDiscovery = UseDiscovery,
            NetworkDevices = [.. project.NetworkDevices],
            DnsServers = [.. project.DnsServers],
            Parallelism = project.Parallelism,
            ConnectionTimeoutSeconds = project.ConnectionTimeoutSeconds,
            CollectorTimeoutMinutes = project.CollectorTimeoutMinutes,
            Ups = project.Ups,
            Map = project.Map,
            DevicePlatforms = Targets.Where(t => t.PlatformEditable && t.Platform.Id is not null).Select(t => new NetworkDeviceEntry(t.Address, t.Platform.Id!)).ToList(),
            Deselected = [.. deselected],
            KnownTargets = Targets.Select(t => t.Address).ToList(),
            Credentials = Credentials.Select(c => SavedCredential.From(c.Profile)).ToList(),
        };
        var runId = run.RunId;
        var started = run.Started;
        var runDirectory = run.Directory;
        try
        {
            var (before, after) = await Task.Run(() =>
            {
                var customerDir = RunStore.CustomerDirectory(output, customer);
                var before = _profiles.Update(output, customer, p => CustomerProfiles.RecordRun(p, now, runId, started, customerDir, runDirectory));
                return (before, _profiles.Load(output, customer));
            });
            if (after is not null && IsCurrent(output, customer)) SetProfile(after, output, customer);
            ProfileSaveNote = ProfileChanges.Describe(before, now);
            // A customer just created should appear in the selection right away.
            if (before is null) _ = RefreshCustomersAsync();
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ProfileSaveNote = Tr($"Customer profile not saved: {ex.Message}");
        }
    }

    // ---------- Earlier runs ----------

    private async Task ReloadProfileRunsAsync()
    {
        if (_profile is not { } profile || _profileKey is not { } key)
        {
            ProfileRuns.Clear();
            return;
        }
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        // Only the latest request shows its result: an older reload (e.g. from "New run") must not overwrite a fresher list.
        var generation = ++_profileRunsGeneration;
        List<ProfileRunItem> items;
        try
        {
            items = await Task.Run(() => RunLocator.WithFolderRuns(profile.Runs, customerDir, key.Customer)
                .Select(e => FullPathOf(customerDir, e) is { } full
                    ? LocalPaths.IsLocal(full)
                        ? new ProfileRunItem(e, full, RunLocator.Matches(full, key.Customer, e))
                        : new ProfileRunItem(e, full, false, remote: true)
                    : new ProfileRunItem(e, e.Path, false))
                .ToList());
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            if (generation == _profileRunsGeneration) ProfileStatus = Tr($"Runs not readable: {ex.Message}");
            return;
        }
        if (_profileKey != key || generation != _profileRunsGeneration) return;
        ProfileRuns.Clear();
        foreach (var item in items) ProfileRuns.Add(item);
    }

    /// <summary>Null for a path Windows does not know (hand-edited file).</summary>
    private static string? FullPathOf(string customerDir, RunEntry entry)
    {
        try
        {
            return RunLocator.FullPath(customerDir, entry);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    /// <summary>Further run folders from the profile for the "Compare with earlier run" selection.</summary>
    private List<string> ProfileRunDirectories()
    {
        if (_profile is not { } profile || _profileKey is not { } key) return [];
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        return profile.Runs.Select(e => FullPathOf(customerDir, e)).OfType<string>().Where(LocalPaths.IsLocal).ToList();
    }

    [RelayCommand]
    private async Task OpenProfileRunAsync(ProfileRunItem? item)
    {
        // Check again: the folder may have changed since it was displayed.
        if (item is null || _profileKey is not { } key || !await Task.Run(() => RunLocator.Matches(item.FullPath, key.Customer, item.Entry))) return;
        // Outside the customer folder (archive, entered by hand): only after a confirmation with the full path.
        var customerDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(RunStore.CustomerDirectory(key.Output, key.Customer)));
        if (!item.FullPath.StartsWith(customerDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            && !_shell.Confirm(Tr($"Open this run folder outside the customer folder in Explorer?\n\n{item.FullPath}")))
            return;
        _shell.Open(item.FullPath);
    }

    /// <summary>Choose a new location by hand; it is only taken over if exactly this run is there.</summary>
    [RelayCommand]
    private async Task CorrectRunPathAsync(ProfileRunItem? item)
    {
        if (item is null || _profileKey is not { } key) return;
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        var folder = _shell.PickFolder(Directory.Exists(customerDir) ? customerDir : key.Output, Tr("Select the new location of the run folder"));
        if (folder is null) return;
        if (!LocalPaths.IsLocal(folder))
        {
            ProfileStatus = Tr("ITDoku does not check runs on network shares (that would be a logon without a target range check). "
                               + "Nothing changed.");
            return;
        }
        if (!await Task.Run(() => RunLocator.Matches(folder, key.Customer, item.Entry)))
        {
            ProfileStatus = Tr($"{folder} does not contain the run of {item.Label} (run.json is missing or belongs to another "
                               + $"customer or run). Nothing changed.");
            return;
        }
        await UpdateProfileAsync(key, p => Relocate(p, customerDir, key.Customer, item.Entry, folder), Tr($"Path of the run of {item.Label} corrected."));
    }

    /// <summary>Searches for all runs not found in the customer folder and in the storage locations (by run ID).</summary>
    [RelayCommand]
    private async Task SearchMissingRunsAsync()
    {
        if (_profile is not { } profile || _profileKey is not { } key) return;
        var missing = ProfileRuns.Where(r => r.Missing).Select(r => r.Entry).ToList();
        if (missing.Count == 0)
        {
            ProfileStatus = Tr("All runs are in their place.");
            return;
        }
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        var locations = profile.RunLocations.ToList();
        List<(RunEntry Entry, string? Dir)> found;
        try
        {
            found = await Task.Run(() => missing
                .Select(e => (Entry: e, Dir: RunLocator.Search(customerDir, key.Customer, e, locations)))
                .Where(x => x.Dir is not null).ToList());
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ProfileStatus = Tr($"Search not possible: {ex.Message}");
            return;
        }
        if (found.Count == 0)
        {
            ProfileStatus = Tr($"{missing.Count} not found. Add a storage location or correct the path manually.");
            return;
        }
        await UpdateProfileAsync(key, p =>
        {
            foreach (var (entry, dir) in found) Relocate(p, customerDir, key.Customer, entry, dir!);
        }, Tr($"{found.Count} of {missing.Count} found again."));
    }

    /// <summary>Removes only the entry from the list; the run folder remains untouched.</summary>
    [RelayCommand]
    private async Task RemoveProfileRunAsync(ProfileRunItem? item)
    {
        if (item is null || _profileKey is not { } key) return;
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        // Only refuse what would be taken up again at the next save anyway (same rule as in WithFolderRuns).
        if (item.Found && string.Equals(Path.GetDirectoryName(item.FullPath), Path.TrimEndingDirectorySeparator(Path.GetFullPath(customerDir)), StringComparison.OrdinalIgnoreCase)
            && await Task.Run(() => RunLocator.HasRawData(item.FullPath)))
        {
            ProfileStatus = Tr("This run is in the customer folder and therefore always appears in the list.");
            return;
        }
        if (!_shell.Confirm(Tr($"Remove the run of {item.Label} from the list of the customer profile?\n\n{item.FullPath}\n\nThe run "
                               + $"folder itself is not deleted or changed.")))
            return;
        await UpdateProfileAsync(key, p => p.Runs.RemoveAll(e => RunLocator.Same(e, item.Entry.RunId, item.Entry.Started)), Tr($"Run of {item.Label} removed from the list."));
    }

    [RelayCommand]
    private async Task AddRunLocationAsync()
    {
        if (_profileKey is not { } key) return;
        var folder = _shell.PickFolder(key.Output, Tr("Select a storage location for earlier runs"));
        if (folder is null) return;
        if (!LocalPaths.IsLocal(folder))
        {
            ProfileStatus = Tr("ITDoku does not search network shares as storage locations (that would be a logon without a target "
                               + "range check). Copy the folder to a local drive or to the USB stick first.");
            return;
        }
        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            ProfileStatus = Tr($"Invalid folder: {ex.Message}");
            return;
        }
        await UpdateProfileAsync(key, p =>
        {
            if (!p.RunLocations.Contains(full, StringComparer.OrdinalIgnoreCase)) p.RunLocations.Add(full);
        }, Tr($"Storage location {full} added. \"Find missing\" also searches there."));
    }

    [RelayCommand]
    private async Task RemoveRunLocationAsync(string? location)
    {
        if (location is null || _profileKey is not { } key) return;
        await UpdateProfileAsync(key, p => p.RunLocations.RemoveAll(l => string.Equals(l, location, StringComparison.OrdinalIgnoreCase)),
            Tr($"Storage location {location} removed (the folders remain)."));
    }

    private static void Relocate(CustomerProfile p, string customerDir, string customer, RunEntry entry, string folder)
    {
        if (RunLocator.EntryFor(customerDir, customer, folder) is not { } moved) return;
        p.Runs.RemoveAll(e => RunLocator.Same(e, entry.RunId, entry.Started));
        p.Runs.Add(moved);
        p.Runs = p.Runs.OrderByDescending(e => e.Started).ToList();
    }

    private async Task UpdateProfileAsync((string Output, string Customer) key, Action<CustomerProfile> change, string done)
    {
        try
        {
            var after = await Task.Run(() =>
            {
                _profiles.Update(key.Output, key.Customer, change);
                return _profiles.Load(key.Output, key.Customer);
            });
            if (_profileKey != key) return;
            if (after is not null) SetProfile(after, key.Output, key.Customer);
            ProfileStatus = done;
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ProfileStatus = Tr($"Customer profile not saved: {ex.Message}");
            return;
        }
        await ReloadProfileRunsAsync();
    }
}
