using System.Collections.ObjectModel;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Core;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.ViewModels;

public enum WizardStep { Project, Preflight, Targets, Run, Result, Redaction }

/// <summary>What the step indicator shows: the current step and whether editing was opened without the preceding
/// steps.</summary>
public sealed record StepView(WizardStep Step, bool RedactionStandalone)
{
    /// <summary>"current", "done" or "todo" for a step of the indicator.</summary>
    public string StateOf(WizardStep step) =>
        Step == step ? "current"
        // Opened from the run list: Project to Result were not passed through in this session.
        : RedactionStandalone && Step == WizardStep.Redaction ? "todo"
        : Step > step ? "done" : "todo";
}

/// <summary>
/// Flow of the wizard: Project → Preflight → Devices (discovery, platform and credentials per device) → Run → Result.
/// Passwords come in only as SecureString (from PasswordBox.SecurePassword) and are never held as string.
/// </summary>
public sealed partial class WizardViewModel : ObservableObject, IDisposable
{
    /// <summary>Limit of displayed messages; the full log is in run.log.</summary>
    internal const int MaxEvents = 2000;

    private readonly IRunEngine _engine;
    private readonly IShell _shell;
    private readonly Func<Action<RunEvent>, IProgress<RunEvent>> _progressFactory;
    private readonly Func<Action<Target>, IProgress<Target>> _targetProgressFactory;
    private ProjectDefinition? _project;
    private IRunHandle? _run;
    private CancellationTokenSource? _cts;
    /// <summary>Counts up runs; progress messages of a closed run (Progress delivers with delay) are discarded.</summary>
    private int _generation;
    /// <summary>No target range given: only the own computer applies (127.0.0.1 was added).</summary>
    private bool _localOnly;

    /// <param name="progressFactory">Default: <see cref="Progress{T}"/> (reports on the UI thread on which the step was
    /// started).</param>
    /// <param name="targetProgressFactory">Likewise for discovery hits that go straight into the list.</param>
    /// <param name="profiles">Customer profiles; default: customer.json in the customer folder.</param>
    /// <param name="vaults">Customer vaults; default: customer-vault.json in the customer folder.</param>
    public WizardViewModel(IRunEngine engine, IShell shell, Func<Action<RunEvent>, IProgress<RunEvent>>? progressFactory = null,
        Func<Action<Target>, IProgress<Target>>? targetProgressFactory = null, ICustomerProfiles? profiles = null, ICustomerVaults? vaults = null)
    {
        _engine = engine;
        _shell = shell;
        _profiles = profiles ?? new FileCustomerProfiles();
        _vaults = vaults ?? new FileCustomerVaults();
        _progressFactory = progressFactory ?? (a => new Progress<RunEvent>(a));
        _targetProgressFactory = targetProgressFactory ?? (a => new Progress<Target>(a));
        // A new or removed profile changes which devices can be read.
        Credentials.CollectionChanged += (_, _) => RefreshAccess();
        var defaults = new ProjectDefinition();
        Parallelism = defaults.Parallelism;
        ConnectionTimeoutSeconds = defaults.ConnectionTimeoutSeconds;
        CollectorTimeoutMinutes = defaults.CollectorTimeoutMinutes;
        UpsRuntimeMinutes = defaults.Ups.RuntimeMinutes;
        UpsLoadPercent = defaults.Ups.LoadPercent;
        UpsBatteryAgeYears = defaults.Ups.BatteryAgeYears;
        UplinkMacs = defaults.Map.UplinkMacs;
        _ = RefreshCustomersAsync();
    }

    // ---------- Flow ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StepNumber), nameof(StepView), nameof(CanChangeLanguage))]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(DiscoverCommand))]
    public partial WizardStep Step { get; set; }

    /// <summary>Editing opened from the run list (not from the result of a run just finished).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StepView))]
    public partial bool RedactionStandalone { get; set; }

    public StepView StepView => new(Step, RedactionStandalone);

    public int StepNumber => (int)Step + 1;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(CancelCommand), nameof(DiscoverCommand), nameof(NewRunCommand),
        nameof(OpenRedactionCommand), nameof(CreateExcelCommand))]
    [NotifyPropertyChangedFor(nameof(CanChangeLanguage))]
    public partial bool IsBusy { get; set; }

    /// <summary>Message for the current step (input error, blocking check).</summary>
    [ObservableProperty]
    public partial string? Error { get; set; }

    // Also while the vault is opening: otherwise a run would start without its profiles, which would then arrive in the middle
    // of the run.
    private bool CanGoNext() => !IsBusy && !VaultBusy && Step is not (WizardStep.Run or WizardStep.Result or WizardStep.Redaction);

    [RelayCommand(CanExecute = nameof(CanGoNext))]
    private async Task NextAsync()
    {
        Error = null;
        switch (Step)
        {
            case WizardStep.Project:
                if (!TryBuildProject()) return;
                Step = WizardStep.Preflight;
                await RunPreflightAsync();
                break;
            case WizardStep.Preflight:
                if (PreflightResults.Any(r => r.Status == CheckStatus.Error))
                {
                    Error = Tr("The preflight check reported an error. Fix it (e.g. choose a different output folder) and go back.");
                    return;
                }
                Step = WizardStep.Targets;
                await PrepareTargetsAsync();
                break;
            case WizardStep.Targets:
                if (!Targets.Any(t => t.Selected) && _project!.RvToolsFiles.Count == 0)
                {
                    Error = Tr("No system selected.");
                    return;
                }
                Step = WizardStep.Run;
                await RunCollectionAsync();
                break;
        }
    }

    private bool CanGoBack() => !IsBusy && !VaultBusy && Step is WizardStep.Preflight or WizardStep.Targets;

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        Error = null;
        Step = Step - 1;
        if (Step == WizardStep.Project)
        {
            // Ranges may change: the run (target range, folder) is created anew.
            CloseRun();
            ClearTargets();
            // Profiles only for marked devices are tied to addresses of this list. With another customer or range a foreign
            // device there might have the same IP and get the password (instead of the general profiles): discard.
            foreach (var item in Credentials.Where(c => c.Profile.RestrictTo is not null).ToList())
                RemoveCredential(item);
        }
    }

    private bool CanCancel() => IsBusy && _cts is not null;

    /// <summary>Cancels discovery or run; data already read is kept and goes into the document.</summary>
    [RelayCommand(CanExecute = nameof(CanCancel))]
    private void Cancel() => _cts?.Cancel();

    /// <summary>
    /// For exiting during a run: cancel and wait until discovery or run (including report) are finished, so that storage, audit
    /// log and passwords are not released while queries still use them.
    /// Returns false if the time limit has expired.
    /// </summary>
    public async Task<bool> StopAsync(TimeSpan timeout)
    {
        _cts?.Cancel();
        var work = Task.WhenAll(NextCommand.ExecutionTask ?? Task.CompletedTask, DiscoverCommand.ExecutionTask ?? Task.CompletedTask);
        var finished = await Task.WhenAny(work, Task.Delay(timeout));
        return finished == work;
    }

    // ---------- 1. Project ----------

    [ObservableProperty] public partial string Customer { get; set; } = "";
    [ObservableProperty] public partial string RangesText { get; set; } = "";
    [ObservableProperty] public partial string ExclusionsText { get; set; } = "";
    [ObservableProperty] public partial string ManualTargetsText { get; set; } = "";
    [ObservableProperty] public partial bool UseDiscovery { get; set; } = true;
    [ObservableProperty] public partial string OutputDirectory { get; set; } = RunPlanning.DefaultOutputDirectory;
    [ObservableProperty] public partial int Parallelism { get; set; }
    [ObservableProperty] public partial int ConnectionTimeoutSeconds { get; set; }
    [ObservableProperty] public partial int CollectorTimeoutMinutes { get; set; }
    [ObservableProperty] public partial int UpsRuntimeMinutes { get; set; }
    [ObservableProperty] public partial int UpsLoadPercent { get; set; }
    [ObservableProperty] public partial int UpsBatteryAgeYears { get; set; }
    [ObservableProperty] public partial int UplinkMacs { get; set; }

    /// <summary>SNMP capture; applies only to this run (a new run starts without it again).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowVendorTreeWarning))]
    public partial SnmpCaptureOption SnmpCapture { get; set; } = SnmpCaptureOption.Default;

    public bool ShowVendorTreeWarning => SnmpCapture.Value == SnmpCaptureMode.VendorTree;

    /// <summary>Linux: sudo -n for the read commands of the script; applies only to this run (default off).</summary>
    [ObservableProperty] public partial bool LinuxSudo { get; set; }

    /// <summary>Fixed network devices for the SSH CLI, one "address=platform" entry each.</summary>
    [ObservableProperty] public partial string NetworkDevicesText { get; set; } = "";

    /// <summary>Hint with the short names of the platforms.</summary>
    public string NetworkDevicesHint => Tr($"Platforms: {string.Join(", ", DeviceList.Ids)}. Example: 10.0.0.2=aruba-cx, "
                                           + $"10.0.0.50=hpe-msa, 10.0.0.1=fortigate, 10.0.0.5=unifi, 10.0.0.6=omada, "
                                           + $"10.0.0.7=aruba-os8, 10.0.0.9=cisco-9800. Firewalls and WLAN controllers optionally with "
                                           + $"a port (10.0.0.1=sophos:4444, 10.0.0.5=unifi:8443); default 443, Sophos 4444, Omada "
                                           + $"8043, Aruba 4343. Omada ID, if the controller does not report it without logon: "
                                           + $"10.0.0.6=omada:443@<Omada ID>.");

    [RelayCommand]
    private void PickOutputDirectory()
    {
        if (_shell.PickFolder(OutputDirectory) is { } folder) OutputDirectory = folder;
    }

    /// <summary>Edit the company template (company.json) of the output folder; applies to all future documents of this
    /// folder.</summary>
    [RelayCommand]
    private async Task EditCompanyTemplateAsync()
    {
        var output = OutputDirectory.Trim();
        // As with the customer profile: a network folder would be a logon without target range check.
        if (output.Length == 0 || !LocalPaths.IsLocal(output))
        {
            Error = Tr("Company template: first choose a local output folder (not on the network).");
            return;
        }
        Error = null;
        _shell.EditCompanyTemplate(await CompanyTemplateViewModel.LoadAsync(output, _shell));
    }

    /// <summary>RVTools exports that are additionally imported (full paths).</summary>
    public ObservableCollection<string> RvToolsFiles { get; } = [];

    [RelayCommand]
    private void AddRvToolsFiles()
    {
        foreach (var file in _shell.PickRvToolsFiles())
            if (!RvToolsFiles.Contains(file, StringComparer.OrdinalIgnoreCase)) RvToolsFiles.Add(file);
    }

    [RelayCommand]
    private void RemoveRvToolsFile(string? file)
    {
        if (file is not null) RvToolsFiles.Remove(file);
    }

    /// <summary>
    /// Stored TLS certificates and SSH host keys of the customer (under "Advanced"). Forget only after a known change (firmware
    /// update, new certificate, HA partner): on the next contact the device counts as new again.
    /// </summary>
    public ObservableCollection<KnownPeerItem> KnownPeerItems { get; } = [];

    [ObservableProperty] public partial string KnownPeersStatus { get; set; } = "";

    // The list belongs to the customer and output folder it was loaded from: if one changes, "Forget" would otherwise hit the
    // same addresses of the other customer. The loaded customer profile likewise.
    partial void OnCustomerChanged(string value)
    {
        ClearKnownPeers();
        ForgetProfileIfOther();
        ForgetVaultIfOther();
    }

    partial void OnOutputDirectoryChanged(string value)
    {
        ClearKnownPeers();
        ForgetProfileIfOther();
        ForgetVaultIfOther();
        _ = RefreshCustomersAsync();
    }

    private void ClearKnownPeers()
    {
        // Suggestions belong to the customer (DCs from their runs).
        DnsSuggestions.Clear();
        DnsSuggestStatus = "";
        if (KnownPeerItems.Count == 0) return;
        KnownPeerItems.Clear();
        KnownPeersStatus = Tr("Customer or output folder changed: show again.");
    }

    [RelayCommand]
    private void LoadKnownPeers() => KnownPeersStatus = ReloadKnownPeers();

    private string ReloadKnownPeers()
    {
        KnownPeerItems.Clear();
        if (string.IsNullOrWhiteSpace(Customer) || string.IsNullOrWhiteSpace(OutputDirectory)) return Tr("Enter customer and output folder first.");
        try
        {
            foreach (var peer in KnownPeers.List(OutputDirectory.Trim(), Customer.Trim())) KnownPeerItems.Add(new KnownPeerItem(peer));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or ArgumentException)
        {
            return Tr($"Not readable: {ex.Message}");
        }
        return KnownPeerItems.Count == 0 ? Tr("Nothing is stored for this customer.") : Tr($"{KnownPeerItems.Count} stored.");
    }

    [RelayCommand]
    private void ForgetKnownPeers()
    {
        // A running run holds its entries in memory and would write forgotten ones back.
        if (IsBusy) return;
        var chosen = KnownPeerItems.Where(p => p.IsSelected).Select(p => p.Peer).ToList();
        if (chosen.Count == 0)
        {
            KnownPeersStatus = Tr("Nothing selected.");
            return;
        }
        var list = string.Join("\n", chosen.Select(p => $"{p.Kind} {p.Key}"));
        if (!_shell.Confirm(Tr($"Forget these entries of the customer \"{Customer.Trim()}\"?\n\n{list}\n\nAt the next contact the "
                               + $"devices count as new again and are stored without a check. Only do this after a known change "
                               + $"(firmware update, new certificate, HA partner).")))
            return;
        string done;
        try
        {
            done = Tr($"{KnownPeers.Forget(OutputDirectory.Trim(), Customer.Trim(), chosen)} forgotten. ");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or ArgumentException)
        {
            KnownPeersStatus = Tr($"Not saved: {ex.Message}");
            return;
        }
        KnownPeersStatus = done + ReloadKnownPeers();
    }

    private bool TryBuildProject()
    {
        var project = new ProjectDefinition
        {
            Customer = Customer.Trim(),
            Ranges = RunPlanning.SplitList(RangesText),
            Exclusions = RunPlanning.SplitList(ExclusionsText),
            OutputDirectory = OutputDirectory.Trim(),
            Parallelism = Parallelism,
            ConnectionTimeoutSeconds = ConnectionTimeoutSeconds,
            CollectorTimeoutMinutes = CollectorTimeoutMinutes,
            Ups = new UpsThresholds { RuntimeMinutes = UpsRuntimeMinutes, LoadPercent = UpsLoadPercent, BatteryAgeYears = UpsBatteryAgeYears },
            Map = new NetworkMapSettings { UplinkMacs = UplinkMacs },
            SnmpCapture = SnmpCapture.Value,
            LinuxSudo = LinuxSudo,
            NetworkDevices = RunPlanning.ParseNetworkDevices(NetworkDevicesText),
            DnsServers = RunPlanning.SplitList(DnsServersText),
            RvToolsFiles = [.. RvToolsFiles],
        };
        var manual = RunPlanning.SplitList(ManualTargetsText);
        var errors = RunPlanning.Validate(project, manual).ToList();
        // An RVTools import alone needs neither discovery nor systems.
        if (!UseDiscovery && manual.Count == 0 && RvToolsFiles.Count == 0)
            errors.Add(Tr("Without discovery, enter at least one system."));
        if (errors.Count > 0)
        {
            Error = string.Join(Environment.NewLine, errors);
            return false;
        }
        _project = project;
        _localOnly = RunPlanning.SplitList(RangesText).Count == 0;
        return true;
    }

    // ---------- 2. Preflight check ----------

    public ObservableCollection<PreflightResult> PreflightResults { get; } = [];

    private async Task RunPreflightAsync()
    {
        IsBusy = true;
        try
        {
            PreflightResults.Clear();
            var output = _project!.OutputDirectory;
            foreach (var r in await Task.Run(() => _engine.Preflight(output)))
                PreflightResults.Add(r);
        }
        catch (Exception ex)
        {
            // When in doubt, block: a check that could not run counts as an error.
            PreflightResults.Add(new PreflightResult(Tr("Preflight check"), CheckStatus.Error, ex.Message));
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ---------- 3. Devices: credentials ----------

    public ObservableCollection<CredentialItem> Credentials { get; } = [];
    [ObservableProperty] public partial string NewProfileName { get; set; } = "";
    [ObservableProperty] public partial string NewUserName { get; set; } = "";
    [ObservableProperty] public partial PurposeOption? NewPurpose { get; set; } = PurposeOption.Options[0];

    /// <summary>Kind of the new profile: user and password, Proxmox API token, SNMPv3 or SNMPv2c community.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewIsToken), nameof(NewIsPassword), nameof(NewIsSnmpV3), nameof(NewIsCommunity), nameof(NewHasUser),
        nameof(NewUserLabel), nameof(NewSecretLabel), nameof(NewIsSshKey), nameof(NewShowsEnable), nameof(NewIsApiKey), nameof(NewHints))]
    public partial KindOption NewKind { get; set; } = KindOption.Options[0];

    /// <summary>SSH key: Linux (previously fixed) or network devices.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewShowsEnable), nameof(NewHints))]
    public partial PurposeOption NewSshPurpose { get; set; } = PurposeOption.SshOptions[0];

    /// <summary>Network device profile: offer an optional enable password.</summary>
    public bool NewShowsEnable => NewKind.Value switch
    {
        CredentialKind.UserPassword => NewPurpose?.Value == CredentialPurpose.Network,
        CredentialKind.SshKey => NewSshPurpose.Value == CredentialPurpose.Network,
        _ => false,
    };

    partial void OnNewPurposeChanged(PurposeOption? value)
    {
        OnPropertyChanged(nameof(NewShowsEnable));
        OnPropertyChanged(nameof(NewHints));
    }

    /// <summary>Purpose the new profile gets: tokens exist only for Proxmox, an API key follows its platform.</summary>
    private CredentialPurpose NewEffectivePurpose => NewKind.Value switch
    {
        CredentialKind.ApiToken => CredentialPurpose.Virtualization,
        CredentialKind.ApiKey => NewKeyPlatform.Purpose,
        CredentialKind.SshKey => NewSshPurpose.Value,
        CredentialKind.UserPassword => NewPurpose?.Value ?? CredentialPurpose.All,
        _ => CredentialPurpose.All,
    };

    /// <summary>
    /// Hints on the chosen kind and purpose from the <see cref="AccessCatalog"/>: where the profile goes, then per matching
    /// system the required account (the same texts as "needs: …" in the list and in the data sheet).
    /// </summary>
    public IReadOnlyList<string> NewHints
    {
        get
        {
            var kind = NewKind.Value;
            var purpose = NewEffectivePurpose;
            var platform = kind == CredentialKind.ApiKey ? NewKeyPlatform.Id : null;
            return [.. AccessCatalog.KindNotes(kind, purpose), .. AccessCatalog.ForProfile(kind, purpose, platform)
                // A key belongs to exactly one platform: there the whole instructions help (where to create it), otherwise the
                // short note per system.
                .Select(g => $"{g.Title}: {(kind == CredentialKind.ApiKey ? AccessCatalog.PlainSetup(g) : g.Account)}")];
        }
    }

    [ObservableProperty] public partial SnmpAuthOption NewSnmpAuth { get; set; } = SnmpAuthOption.Default;
    [ObservableProperty] public partial SnmpPrivOption NewSnmpPriv { get; set; } = SnmpPrivOption.Default;

    public bool NewIsToken => NewKind.Value == CredentialKind.ApiToken;
    /// <summary>User and password (only then is there a purpose selection).</summary>
    public bool NewIsPassword => NewKind.Value == CredentialKind.UserPassword;
    public bool NewIsSnmpV3 => NewKind.Value == CredentialKind.SnmpV3;
    public bool NewIsCommunity => NewKind.Value == CredentialKind.SnmpCommunity;
    public bool NewIsSshKey => NewKind.Value == CredentialKind.SshKey;
    public bool NewIsApiKey => NewKind.Value == CredentialKind.ApiKey;

    /// <summary>API key: for which platform (a key never goes to devices of another vendor); the purpose follows from
    /// it.</summary>
    public IReadOnlyList<ApiKeyPlatform> KeyPlatforms { get; } = ApiKeyPlatforms.All;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewHints))]
    public partial ApiKeyPlatform NewKeyPlatform { get; set; } = ApiKeyPlatforms.All[0];

    /// <summary>SSH key: path to the private key file on this computer.</summary>
    [ObservableProperty] public partial string NewKeyFile { get; set; } = "";

    /// <summary>New profile only for the devices marked in the list (otherwise for all matching ones, as before).</summary>
    [ObservableProperty] public partial bool NewOnlyMarked { get; set; }
    /// <summary>A community and an API key have no user.</summary>
    public bool NewHasUser => !NewIsCommunity && NewKind.Value != CredentialKind.ApiKey;
    public string NewUserLabel => NewKind.Value switch
    {
        CredentialKind.ApiToken => Tr("Token ID (user@realm!name)"),
        CredentialKind.SnmpV3 => Tr("SNMPv3 user"),
        CredentialKind.SshKey => Tr("SSH user"),
        _ => Tr("User (DOMAIN\\name)"),
    };
    public string NewSecretLabel => NewKind.Value switch
    {
        CredentialKind.ApiToken => "Secret (UUID)",
        CredentialKind.SnmpV3 => Tr("Auth passphrase"),
        CredentialKind.SnmpCommunity => "Community",
        CredentialKind.SshKey => Tr("Passphrase (empty if none)"),
        CredentialKind.ApiKey => Tr("API key"),
        _ => Tr("Password"),
    };

    /// <summary>
    /// Adds a profile. The UI takes password, token secret or passphrases directly from the PasswordBoxes; the profile keeps
    /// its own read-only copies. The caller releases the copies passed in.
    /// </summary>
    /// <param name="privacy">SNMPv3: privacy passphrase; otherwise without meaning.</param>
    /// <param name="enable">Network devices: optional enable password; otherwise without meaning.</param>
    public bool AddCredential(SecureString password, SecureString? privacy = null, SecureString? enable = null)
    {
        Error = null;
        var kind = NewKind.Value;
        // An API key has no user; the field carries the platform it may go to.
        var user = kind switch { CredentialKind.SnmpCommunity => "", CredentialKind.ApiKey => NewKeyPlatform.Id, _ => NewUserName.Trim() };
        var name = NewProfileName.Trim();
        if (name.Length == 0) name = kind switch { CredentialKind.SnmpCommunity => Tr("SNMP community"), CredentialKind.ApiKey => Tr($"{NewKeyPlatform.Family} (API key)"), _ => user };
        // Tokens exist only for Proxmox, SNMP only on network devices: the purpose is thus fixed, the selection does not apply.
        var spec = new CredentialSpec(name, kind, user, NewEffectivePurpose,
            kind == CredentialKind.SshKey ? NewKeyFile.Trim().Trim('"') : null,
            kind == CredentialKind.SnmpV3 ? NewSnmpAuth.Value : SnmpAuthProtocol.None,
            kind == CredentialKind.SnmpV3 ? NewSnmpPriv.Value : SnmpPrivProtocol.None);
        if (TryCreateCredential(spec, NewOnlyMarked, password, privacy, enable, out var item, out var skipped) is { } problem)
        {
            Error = problem;
            return false;
        }
        Credentials.Add(item!);
        ResetCredentialForm();
        if (skipped.Count > 0) Error = Tr($"Profile added, but it {NotForText(skipped)}");
        // Deliberately leave the purpose: whoever enters several BMC accounts should not accidentally have one set to "All".
        return true;
    }

    /// <summary>After adding; "Marked only" applies to this one profile, the next should not be restricted unnoticed.</summary>
    private void ResetCredentialForm()
    {
        NewProfileName = "";
        NewUserName = "";
        NewKeyFile = "";
        NewOnlyMarked = false;
    }

    private static string NotForText(IEnumerable<string> skipped) => Tr($"does not apply to {string.Join(", ", skipped)}: type or "
                                                                        + $"purpose do not fit there.");

    /// <summary>File and path problems (stick removed, no access, network path): show as a hint instead of aborting.</summary>
    private static bool IsFileProblem(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException;

    /// <summary>Details of a new credential profile without secret (from the form or the vault).</summary>
    private sealed record CredentialSpec(string Name, CredentialKind Kind, string User, CredentialPurpose Purpose, string? KeyFile,
        SnmpAuthProtocol SnmpAuth, SnmpPrivProtocol SnmpPriv)
    {
        public SavedCredential ToSaved() => new(Name, Kind, User, Purpose, SnmpAuth, SnmpPriv, KeyFile, null);
    }

    /// <summary>
    /// Checks a new profile (required fields, catalog, marked devices) and builds it with its own read-only copies of the
    /// secrets; the caller releases the ones passed in. One place for form and vault. Returns the error text or null.
    /// </summary>
    private string? TryCreateCredential(CredentialSpec spec, bool onlyMarked, SecureString password, SecureString? privacy, SecureString? enable,
        out CredentialItem? item, out List<string> skipped, bool fromVault = false)
    {
        item = null;
        skipped = [];
        var (name, kind, user, purpose) = (spec.Name, spec.Kind, spec.User, spec.Purpose);
        IReadOnlySet<string>? restrictTo = null;
        var marked = Targets.Where(t => t.IsMarked).ToList();
        if (onlyMarked)
        {
            if (marked.Count == 0)
                return Tr("No devices marked. Mark the devices in the list to which the profile is to apply (click; use Ctrl or "
                          + "Shift for several).");
            restrictTo = marked.Select(t => t.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        var saved = spec.ToSaved();
        var candidate = CredentialFactory.Candidate(saved, password, restrictTo);
        var problem = CredentialFactory.SecretProblem(kind, name, user, password, privacy, Credentials.Select(c => c.Profile).ToList())
                      ?? CollectorCatalog.ProfileProblem(candidate);
        // Only for marked devices, but usable on none of them (kind or purpose does not fit): better to say right away what is
        // missing there.
        if (problem is null && restrictTo is not null)
        {
            // Only the marked devices where it would actually be used: "applies to" should not name devices it never goes to.
            var fitting = marked.Where(m => UsesProfile(Effective(m), candidate)).ToList();
            if (fitting.Count == 0)
                problem = Tr($"The profile does not fit any of the marked devices (type or purpose). Required there: "
                             + $"{string.Join("; ", marked.Select(m => m.Needs).Distinct())}.");
            skipped = marked.Except(fitting).Select(m => m.Address).ToList();
            restrictTo = fitting.Select(t => t.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        if (problem is not null) return problem;
        item = new CredentialItem(CredentialFactory.Build(saved, password, privacy, enable, restrictTo), fromVault);
        return null;
    }

    [RelayCommand]
    private void RemoveCredential(CredentialItem? item)
    {
        if (item is null || !Credentials.Remove(item)) return;
        item.Profile.DisposeSecrets();
    }

    // ---------- 3. Devices: list ----------

    public ObservableCollection<TargetItem> Targets { get; } = [];
    [ObservableProperty] public partial string AddTargetText { get; set; } = "";

    /// <summary>Key figures above the list.</summary>
    [ObservableProperty] public partial int ReadableCount { get; set; }
    [ObservableProperty] public partial int MissingAccessCount { get; set; }
    [ObservableProperty] public partial int SelectedCount { get; set; }
    [ObservableProperty] public partial int MarkedCount { get; set; }

    private async Task PrepareTargetsAsync()
    {
        if (!TryEnsureRun()) return;
        await RefreshVaultAsync();
        foreach (var t in RunPlanning.ManualTargets(RunPlanning.SplitList(ManualTargetsText)))
            AddOrUpdateTarget(t, manual: true);
        // Entries under "Advanced" (address=platform) are in the list even without a discovery hit.
        foreach (var entry in _project!.NetworkDevices)
            AddOrUpdateTarget(new Target { Address = entry.Address.Trim() }, manual: true);
        // Pure localhost run: no discovery in 127.0.0.1, otherwise the same computer would be in the list twice.
        if (UseDiscovery && !_localOnly && !Targets.Any(t => t.FromDiscovery))
            await DiscoverAsync();
    }

    private bool CanDiscover() => !IsBusy && Step == WizardStep.Targets && !_localOnly;

    [RelayCommand(CanExecute = nameof(CanDiscover))]
    private async Task DiscoverAsync()
    {
        if (!TryEnsureRun()) return;
        IsBusy = true;
        _cts = new CancellationTokenSource();
        CancelCommand.NotifyCanExecuteChanged();
        try
        {
            var run = _run!;
            var ct = _cts.Token;
            // Hits go into the list immediately; messages of a run closed in the meantime are discarded.
            var generation = _generation;
            var live = _targetProgressFactory(t =>
            {
                if (generation == _generation) AddOrUpdateTarget(t, manual: false);
            });
            var found = await Task.Run(() => run.DiscoverAsync(ct, live), ct);
            // All of them once more: a message may still be in transit; existing rows are only updated.
            foreach (var t in found) AddOrUpdateTarget(t, manual: false);
            if (found.Count == 0) Error = Tr("No system was found in the ranges.");
        }
        catch (OperationCanceledException)
        {
            Error = Tr("Discovery canceled. What had been found up to then is in the list.");
        }
        catch (Exception ex)
        {
            // E.g. output folder no longer writable (stick removed): show it, the wizard stays usable.
            Error = Tr($"Discovery failed: {ex.Message}");
        }
        finally
        {
            DisposeCts();
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void AddTarget()
    {
        Error = null;
        var entries = RunPlanning.SplitList(AddTargetText);
        // Same rule as in the Project step: without a target range only the own computer.
        if (_localOnly && entries.Any(e => !RunPlanning.IsAllowedWithoutRange(e)))
        {
            Error = Tr("Without a target range, only this computer is possible. For further systems, enter a range in the Project "
                       + "step.");
            return;
        }
        foreach (var t in RunPlanning.ManualTargets(entries))
            AddOrUpdateTarget(t, manual: true);
        // Also under "Manually added systems": that way they get into the customer profile at run start, and a further run in
        // this session has them again (otherwise its profile would overwrite the list without them).
        var known = RunPlanning.SplitList(ManualTargetsText);
        var added = entries.Where(e => !known.Any(k => DeviceList.SameAddress(k, e))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (added.Count > 0) ManualTargetsText = string.Join(Environment.NewLine, known.Concat(added));
        AddTargetText = "";
    }

    [RelayCommand]
    private void SelectAll(bool selected)
    {
        foreach (var t in Targets) t.Selected = selected;
    }

    /// <summary>
    /// New row (sorted in by address) or, if discovery reports an already listed device, update its data: selection, platform
    /// and the technician's marking are kept. Manually added devices are selected.
    /// </summary>
    private void AddOrUpdateTarget(Target target, bool manual)
    {
        var item = Targets.FirstOrDefault(t => DeviceList.SameAddress(t.Address, target.Address));
        if (item is null)
        {
            item = new TargetItem(target, fromDiscovery: !manual, ListedPlatform(target.Address));
            if (manual) item.Selected = true;
            ApplyProfileTo(item, manual);
            item.PropertyChanged += OnTargetChanged;
            var index = 0;
            while (index < Targets.Count && AddressSort.Compare(Targets[index].Address, target.Address) <= 0) index++;
            Targets.Insert(index, item);
        }
        else if (!manual)
        {
            item.Update(target);
        }
        else
        {
            return;
        }
        UpdateAccess(item);
        UpdateCounts();
    }

    private void OnTargetChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (sender is not TargetItem item) return;
        if (e.PropertyName == nameof(TargetItem.Platform)) UpdateAccess(item);
        if (e.PropertyName is nameof(TargetItem.Platform) or nameof(TargetItem.Selected) or nameof(TargetItem.IsMarked)) UpdateCounts();
    }

    private void ClearTargets()
    {
        foreach (var t in Targets) t.PropertyChanged -= OnTargetChanged;
        Targets.Clear();
        UpdateCounts();
    }

    /// <summary>Re-evaluate all rows (profile added or removed).</summary>
    private void RefreshAccess()
    {
        foreach (var t in Targets) UpdateAccess(t);
        UpdateCounts();
    }

    /// <summary>
    /// Whether and with what the device is read, with platform from list and selection as in the run. Not just "some collector
    /// matches": SNMP matches every unrecognized system, but without an SNMP profile nothing would be read there. Untouched
    /// rows follow the evaluation; what the technician selected or deselected stays.
    /// </summary>
    private void UpdateAccess(TargetItem item)
    {
        var effective = Effective(item);
        var jobs = CollectorCatalog.Plan([effective], Credentials.Select(c => c.Profile).ToList());
        item.SetAccess(effective, jobs, AccessNeeds.For(effective), AccessNeeds.Guides(effective));
        if (!item.Touched) item.AutoSelect(item.Supported);
    }

    private void UpdateCounts()
    {
        ReadableCount = Targets.Count(t => t.Supported);
        MissingAccessCount = Targets.Count - ReadableCount;
        SelectedCount = Targets.Count(t => t.Selected);
        MarkedCount = Targets.Count(t => t.IsMarked);
    }

    /// <summary>The target as the run sees it: with platform from the list under "Advanced" or the selection in the
    /// row.</summary>
    private Target Effective(TargetItem item)
    {
        var entries = DeviceEntries(item);
        try
        {
            return entries.Count == 0 ? item.Target : DeviceList.Apply([item.Target], entries).Single(t => DeviceList.SameAddress(t.Address, item.Address));
        }
        catch (ArgumentException)
        {
            return item.Target;
        }
    }

    private List<NetworkDeviceEntry> DeviceEntries(TargetItem item)
    {
        var listed = _project?.NetworkDevices.Where(e => DeviceList.SameAddress(e.Address, item.Address)).ToList() ?? [];
        if (listed.Count > 0) return listed;
        return item.Platform.Id is { } id ? [new NetworkDeviceEntry(item.Address, id)] : [];
    }

    /// <summary>For the run: list under "Advanced" plus the platforms chosen in the rows.</summary>
    private List<NetworkDeviceEntry> EffectiveDevices() =>
        [.. _project?.NetworkDevices ?? [], .. Targets.Where(t => t.PlatformEditable && t.Platform.Id is not null).Select(t => new NetworkDeviceEntry(t.Address, t.Platform.Id!))];

    private string? ListedPlatform(string address) =>
        _project?.NetworkDevices.FirstOrDefault(e => DeviceList.SameAddress(e.Address, address))?.Platform;

    private static bool UsesProfile(Target target, CredentialProfile profile) =>
        CollectorCatalog.Plan([target], [profile]).Any(j => j.Credentials.Contains(profile));

    // ---------- 5. Run ----------

    public ObservableCollection<RunEvent> Events { get; } = [];
    [ObservableProperty] public partial int Completed { get; set; }
    [ObservableProperty] public partial int Total { get; set; }
    [ObservableProperty] public partial string CurrentActivity { get; set; } = "";

    private async Task RunCollectionAsync()
    {
        if (!TryEnsureRun())
        {
            Step = WizardStep.Targets;
            return;
        }
        var run = _run!;
        IsBusy = true;
        // Do not carry the discovery progress (e.g. 254 of 256 addresses) into the run.
        Events.Clear();
        Completed = 0;
        Total = 0;
        _cts = new CancellationTokenSource();
        CancelCommand.NotifyCanExecuteChanged();
        // Only after the cancellation token: the run can also be canceled while saving (then it does not start at all).
        ProfileSaveNote = "";
        try
        {
            // Only what the technician deselected themselves: devices that are unchecked merely for lack of access would
            // otherwise stay permanently deselected even with later credentials.
            await SaveProfileAsync(run, Targets.Where(t => t.Touched && !t.Selected).Select(t => t.Target.Address).ToArray());
        }
        catch (Exception ex)
        {
            // The profile is an aid for later: an unexpected error must not prevent the run.
            ProfileSaveNote = Tr($"Customer profile not saved ({ex.GetType().Name}): {ex.Message}");
        }
        try
        {
            await SaveVaultAsync();
        }
        catch (Exception ex)
        {
            // As with the profile: the vault must not prevent the run.
            VaultSaveNote = Tr($"Vault not saved ({ex.GetType().Name}): {ex.Message}");
        }
        string? problem = null;
        var cancelled = false;
        IReadOnlyList<CollectorOutput>? outputs = null;
        try
        {
            try
            {
                var ct = _cts.Token;
                var targets = Targets.Where(t => t.Selected).Select(t => t.Target).ToArray();
                var deselected = Targets.Where(t => !t.Selected).Select(t => t.Target.Address).ToArray();
                var profiles = Credentials.Select(c => c.Profile).ToArray();
                var devices = EffectiveDevices();
                outputs = await Task.Run(() => run.CollectAsync(targets, profiles, ct, deselected, devices), ct);
            }
            catch (OperationCanceledException)
            {
                cancelled = true;
            }
            catch (Exception ex)
            {
                // Unexpected error (e.g. stick removed): still try to get what was read into the document.
                problem = Tr($"The run was ended because of an error: {ex.Message}");
            }
            finally
            {
                DisposeCts();
            }

            try
            {
                // Also after a cancellation: what was read goes into the document.
                Report = await Task.Run(run.WriteReport);
                Summary = Summarize(outputs, cancelled, problem) + (Report.RedactionNote is { } note ? " " + note : "");
                Fixes = outputs is null ? [] : AccessCatalog.Fixes(outputs);
            }
            catch (Exception ex)
            {
                Summary = Tr($"{(problem is null ? "" : problem + " ")}The document could not be written: {ex.Message}");
            }
            RunDirectory = run.Directory;
            await LoadEarlierRunsAsync();
        }
        finally
        {
            // The wizard must never get stuck in the Run step.
            IsBusy = false;
            Step = WizardStep.Result;
        }
    }

    private static string Summarize(IReadOnlyList<CollectorOutput>? outputs, bool cancelled, string? problem)
    {
        // On cancel or error the runner returns no result list; numbers would then be wrong (0/0/0/0).
        if (outputs is null)
            return Tr($"{(problem ?? Tr("Run canceled."))} What had been read up to then is in the document; details in run.log.");
        return CollectSummary.Text(outputs);
    }

    private void OnEvent(RunEvent e)
    {
        Events.Add(e);
        while (Events.Count > MaxEvents) Events.RemoveAt(0);
        if (e.Completed is { } done) Completed = done;
        if (e.Total is { } total) Total = total;
        CurrentActivity = e.Format();
    }

    // ---------- 6. Result ----------

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenWordCommand), nameof(OpenHtmlCommand), nameof(OpenExcelCommand), nameof(CreateExcelCommand))]
    public partial ReportFiles? Report { get; set; }

    /// <summary>Excel file is being written (blocks comparison and new run, which also write the document).</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CreateExcelCommand), nameof(CompareCommand), nameof(NewRunCommand), nameof(OpenRedactionCommand))]
    public partial bool ExcelBusy { get; set; }

    [ObservableProperty] public partial string ExcelStatus { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenFolderCommand), nameof(CompareCommand), nameof(OpenRedactionCommand), nameof(CreateExcelCommand))]
    public partial string? RunDirectory { get; set; }

    [ObservableProperty] public partial string Summary { get; set; } = "";

    /// <summary>What helps with failed queries (the same texts as the "Remedy" column in the document).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFixes))]
    public partial IReadOnlyList<AccessFix> Fixes { get; set; } = [];

    public bool HasFixes => Fixes.Count > 0;

    private bool HasReport() => Report is not null;
    private bool HasRunDirectory() => RunDirectory is not null;

    [RelayCommand(CanExecute = nameof(HasReport))]
    private void OpenWord() => OpenInRun(Report!.Word, ".docx");

    [RelayCommand(CanExecute = nameof(HasReport))]
    private void OpenHtml() => OpenInRun(Report!.Html, ".html");

    [RelayCommand(CanExecute = nameof(HasRunDirectory))]
    private void OpenFolder() => OpenInRun(RunDirectory!, null);

    private bool HasExcel() => Report?.Excel is not null;

    [RelayCommand(CanExecute = nameof(HasExcel))]
    private void OpenExcel() => OpenInRun(Report!.Excel!, ".xlsx");

    // Not alongside run, comparison or editing: they write the document including the Excel file themselves.
    private bool CanCreateExcel() => Report is not null && RunDirectory is not null && !ExcelBusy && !IsComparing && !IsBusy && !RedactionBusy;

    /// <summary>
    /// Only the Excel file, with document edits and company template of the existing document (copies in the run folder); Word
    /// and HTML stay as they are (often already edited by hand). After that every regeneration writes it too.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanCreateExcel))]
    private async Task CreateExcelAsync()
    {
        var dir = RunDirectory!;
        ExcelBusy = true;
        ExcelStatus = Tr("Writing Excel file …");
        try
        {
            var path = await Task.Run(() => RunInfo.Read(dir) is { } info
                ? ReportWriter.WriteExcel(dir, info.Customer, info.Started)
                : throw new IOException(Tr("No readable run.json in the run folder.")));
            if (Report is { } report && string.Equals(dir, RunDirectory, StringComparison.OrdinalIgnoreCase)) Report = report with { Excel = path };
            ExcelStatus = Tr("Excel file created; it is also written every time the document is regenerated.");
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ExcelStatus = Tr($"Excel file not created: {ex.Message}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A programming error while building the table must not terminate the UI; the document is not affected.
            ExcelStatus = Tr($"Excel file not created ({ex.GetType().Name}): {ex.Message}");
        }
        finally
        {
            ExcelBusy = false;
        }
    }

    /// <summary>
    /// Opens only the own run folder or a document in it with the expected extension, so that later no arbitrary path (e.g.
    /// from raw data) reaches the shell.
    /// </summary>
    private void OpenInRun(string path, string? extension)
    {
        if (RunDirectory is null) return;
        OpenInFolder(RunDirectory, path, extension);
    }

    /// <summary>Like <see cref="OpenInRun"/> for a specific run folder (editing an earlier run).</summary>
    private void OpenInFolder(string runDirectory, string path, string? extension)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(runDirectory));
        var full = Path.GetFullPath(path);
        var allowed = extension is null
            ? string.Equals(full, root, StringComparison.OrdinalIgnoreCase)
            : full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
              && string.Equals(Path.GetExtension(full), extension, StringComparison.OrdinalIgnoreCase);
        if (allowed) _shell.Open(full);
    }

    // ---------- Comparison with an earlier run ----------

    /// <summary>Earlier runs of the same customer (most recent first); empty if there are none.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEarlierRuns))]
    public partial IReadOnlyList<EarlierRun> EarlierRuns { get; set; } = [];

    public bool HasEarlierRuns => EarlierRuns.Count > 0;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CompareCommand))]
    public partial EarlierRun? SelectedEarlierRun { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CompareCommand), nameof(NewRunCommand), nameof(OpenRedactionCommand), nameof(CreateExcelCommand))]
    public partial bool IsComparing { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenChangesWordCommand), nameof(OpenChangesHtmlCommand), nameof(OpenChangesExcelCommand))]
    public partial CompareFiles? Changes { get; set; }

    /// <summary>The change report also as an Excel file (checkbox before "Compare"); an existing one is rewritten
    /// anyway.</summary>
    [ObservableProperty] public partial bool CompareExcel { get; set; }

    [ObservableProperty] public partial string CompareSummary { get; set; } = "";

    /// <summary>Reading neighboring folders can take a while on a stick or share: not on the UI thread.</summary>
    private async Task LoadEarlierRunsAsync()
    {
        var dir = RunDirectory;
        try
        {
            var more = ProfileRunDirectories();
            EarlierRuns = dir is null ? [] : await Task.Run(() => CompareWriter.EarlierRuns(dir, more));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            EarlierRuns = [];
        }
        SelectedEarlierRun = EarlierRuns.FirstOrDefault();
    }

    private bool CanCompare() => SelectedEarlierRun is not null && RunDirectory is not null && !IsComparing && !ExcelBusy;

    /// <summary>Change report against the chosen earlier run; files only, no network.</summary>
    [RelayCommand(CanExecute = nameof(CanCompare))]
    private async Task CompareAsync()
    {
        var old = SelectedEarlierRun!;
        var dir = RunDirectory!;
        IsComparing = true;
        CompareSummary = Tr("Comparing …");
        try
        {
            var excel = CompareExcel;
            var files = await Task.Run(() => CompareWriter.Write(old.Directory, dir, excel: excel));
            Changes = files;
            // The comparison rewrites the main document including its existing Excel file; a note on that is in the summary.
            ExcelStatus = "";
            CompareSummary =Tr($"Compared with the run of {old.Label}: {files.Comparison.SummaryText}.{(files.MainNote is { } note ? " " + note : "")}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                       or System.Text.Json.JsonException)
        {
            Changes = null;
            CompareSummary = Tr($"Comparison not possible: {ex.Message}");
        }
        catch (Exception ex)
        {
            // Unexpected errors (e.g. unusual raw data) must not terminate the UI; the run itself is finished.
            Changes = null;
            CompareSummary = Tr($"Comparison not possible ({ex.GetType().Name}): {ex.Message}");
        }
        finally
        {
            IsComparing = false;
        }
    }

    private bool HasChanges() => Changes is not null;

    [RelayCommand(CanExecute = nameof(HasChanges))]
    private void OpenChangesWord() => OpenInRun(Changes!.Word, ".docx");

    [RelayCommand(CanExecute = nameof(HasChanges))]
    private void OpenChangesHtml() => OpenInRun(Changes!.Html, ".html");

    private bool HasChangesExcel() => Changes?.Excel is not null;

    [RelayCommand(CanExecute = nameof(HasChangesExcel))]
    private void OpenChangesExcel() => OpenInRun(Changes!.Excel!, ".xlsx");

    // Not during the comparison: it still writes into the run folder, and the result would otherwise belong to the new run.
    private bool CanStartNew() => !IsBusy && !IsComparing && !ExcelBusy;

    /// <summary>New run: reset everything, discard passwords.</summary>
    [RelayCommand(CanExecute = nameof(CanStartNew))]
    private void NewRun()
    {
        CloseRun();
        DnsSuggestions.Clear();
        DnsSuggestStatus = "";
        foreach (var c in Credentials)
        {
            c.Profile.DisposeSecrets();
        }
        Credentials.Clear();
        // With the profiles also the vault: the key stays in memory no longer than necessary; open it again for the next run.
        // Templates only from the vault go too: without a loaded profile no later customer change would clear them away.
        if (_vaultFor is not null) DropVaultOnlyTemplates();
        CloseVaultSession();
        _vaultFor = null;
        VaultStatus = "";
        NewOnlyMarked = false;
        ClearTargets();
        Events.Clear();
        PreflightResults.Clear();
        Report = null;
        ExcelStatus = "";
        RunDirectory = null;
        Summary = "";
        Fixes = [];
        EarlierRuns = [];
        SelectedEarlierRun = null;
        Changes = null;
        CompareSummary = "";
        Completed = 0;
        Total = 0;
        CurrentActivity = "";
        Error = null;
        // The vendor tree reads more than usual: do not silently carry it into the next run.
        SnmpCapture = SnmpCaptureOption.Default;
        // sudo can trigger security emails at the customer: likewise only for the run it was chosen for.
        LinuxSudo = false;
        ProfileSaveNote = "";
        VaultSaveNote = "";
        CredentialTemplateNote = "";
        Step = WizardStep.Project;
        // The run just finished is now in the profile's list.
        _ = ReloadProfileRunsAsync();
    }

    // ---------- Helpers ----------

    /// <summary>Creates the run (folder, project.json, audit log) on first need; errors appear in the wizard.</summary>
    private bool TryEnsureRun()
    {
        if (_run is not null) return true;
        try
        {
            var generation = _generation;
            _run = _engine.Start(_project!, _progressFactory(e =>
            {
                if (generation == _generation) OnEvent(e);
            }));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Error = Tr($"The run could not be created: {ex.Message}");
            return false;
        }
    }

    private void CloseRun()
    {
        _generation++;
        _run?.Dispose();
        _run = null;
    }

    private void DisposeCts()
    {
        _cts?.Dispose();
        _cts = null;
        CancelCommand.NotifyCanExecuteChanged();
    }

    public void Dispose()
    {
        _disposed = true;
        _cts?.Cancel();
        DisposeCts();
        CloseRun();
        CloseVaultSession();
        foreach (var c in Credentials)
        {
            c.Profile.DisposeSecrets();
        }
    }
}

/// <summary>A credential profile in the list (without password display).</summary>
public sealed partial class CredentialItem(CredentialProfile profile, bool fromVault = false) : ObservableObject
{
    public CredentialProfile Profile { get; } = profile;
    /// <summary>Came from the vault: without the <see cref="SaveInVault"/> checkbox it is removed there at run start.</summary>
    public bool FromVault { get; internal set; } = fromVault;
    /// <summary>Save (encrypted) in the customer's vault at run start; default off, on for those fetched from the
    /// vault.</summary>
    [ObservableProperty] public partial bool SaveInVault { get; set; } = fromVault;
    public string Name => Profile.Name;
    public string UserName => Profile.UserName ?? "";
    public string Scope => Profile.RestrictTo is not { } only ? Tr("all matching devices")
        : only.Count <= 3 ? string.Join(", ", only.Order(AddressOrder))
        : Tr($"{only.Count} devices: {string.Join(", ", only.Order(AddressOrder).Take(2))} …");

    private static readonly IComparer<string> AddressOrder = AddressSort.Comparer;
    public string Purpose => Profile.Kind switch
    {
        CredentialKind.ApiToken => Tr("Proxmox (API token)"),
        CredentialKind.ApiKey => Tr($"{ApiKeyPlatforms.Of(Profile)?.Family ?? Tr("unknown platform")} (API key)"),
        CredentialKind.SnmpV3 => Tr("Network devices (SNMPv3)"),
        CredentialKind.SnmpCommunity => Tr("Network devices (SNMPv2c, unencrypted)"),
        CredentialKind.SshKey => Profile.Purpose switch
        {
            CredentialPurpose.Network => Tr("Network devices (SSH key)"),
            CredentialPurpose.Storage => Tr("Storage systems (SSH key)"),
            _ => Tr("Linux (SSH key)"),
        },
        _ => CredentialPurposes.Label(Profile.Purpose),
    } + (Profile.HasEnableSecret ? Tr(", with enable password") : "");
}

/// <summary>Entry of the "Kind" selection in the credentials step.</summary>
public sealed record KindOption(CredentialKind Value, string Label)
{
    public static IReadOnlyList<KindOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<KindOption>> OptionsByLanguage = new(() => [
        new(CredentialKind.UserPassword, Tr("User and password")),
        new(CredentialKind.ApiToken, Tr("API token (Proxmox)")),
        new(CredentialKind.SnmpV3, Tr("SNMPv3 (network devices)")),
        new(CredentialKind.SnmpCommunity, Tr("SNMPv2c community")),
        new(CredentialKind.SshKey, Tr("SSH key (Linux, network, storage)")),
        new(CredentialKind.ApiKey, Tr("API key (FortiGate, Palo Alto, UniFi, Omada)")),
    ]);

    public override string ToString() => Label;
}

/// <summary>Auth method for SNMPv3; default SHA-256 (see <see cref="SnmpProfiles.DefaultAuth"/>).</summary>
public sealed record SnmpAuthOption(SnmpAuthProtocol Value, string Label)
{
    public static IReadOnlyList<SnmpAuthOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<SnmpAuthOption>> OptionsByLanguage = new(() => [
        new(SnmpAuthProtocol.Sha256, "SHA-256"),
        new(SnmpAuthProtocol.Sha384, "SHA-384"),
        new(SnmpAuthProtocol.Sha512, "SHA-512"),
        new(SnmpAuthProtocol.Sha1, Tr("SHA-1 (deprecated)")),
        new(SnmpAuthProtocol.Md5, Tr("MD5 (deprecated)")),
    ]);

    public static SnmpAuthOption Default => Options.Single(o => o.Value == SnmpProfiles.DefaultAuth);

    public override string ToString() => Label;
}

/// <summary>Privacy method for SNMPv3; default AES-128 (see <see cref="SnmpProfiles.DefaultPriv"/>).</summary>
public sealed record SnmpPrivOption(SnmpPrivProtocol Value, string Label)
{
    public static IReadOnlyList<SnmpPrivOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<SnmpPrivOption>> OptionsByLanguage = new(() => [
        new(SnmpPrivProtocol.Aes128, "AES-128"),
        new(SnmpPrivProtocol.Aes192, "AES-192"),
        new(SnmpPrivProtocol.Aes256, "AES-256"),
        new(SnmpPrivProtocol.Des, Tr("DES (deprecated)")),
    ]);

    public static SnmpPrivOption Default => Options.Single(o => o.Value == SnmpProfiles.DefaultPriv);

    public override string ToString() => Label;
}

/// <summary>Entry of the "SNMP capture" selection.</summary>
public sealed record SnmpCaptureOption(SnmpCaptureMode Value, string Label)
{
    public static IReadOnlyList<SnmpCaptureOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<SnmpCaptureOption>> OptionsByLanguage = new(() => [
        new(SnmpCaptureMode.Off, Tr("Off")),
        new(SnmpCaptureMode.Read, Tr("Values read")),
        new(SnmpCaptureMode.VendorTree, Tr("Values read and vendor tree")),
    ]);

    public static SnmpCaptureOption Default => Options[0];

    public override string ToString() => Label;
}

/// <summary>Entry of the purpose selection (value and text in one place, see <see cref="CredentialPurposes"/>).</summary>
public sealed record PurposeOption(CredentialPurpose Value)
{
    public static IReadOnlyList<PurposeOption> Options { get; } = CredentialPurposes.Values.Select(p => new PurposeOption(p)).ToArray();

    /// <summary>Purposes for SSH keys; Linux first (previous behavior).</summary>
    public static IReadOnlyList<PurposeOption> SshOptions { get; } = [new(CredentialPurpose.Linux), new(CredentialPurpose.Network), new(CredentialPurpose.Storage)];
    public string Label => CredentialPurposes.Label(Value);
    public override string ToString() => Label;
}

/// <summary>Platform selection per device; "automatic" = as detected.</summary>
public sealed record PlatformOption(string? Id, string Label)
{
    public static PlatformOption Automatic => AutomaticByLanguage.Value;

    private static readonly PerLanguage<PlatformOption> AutomaticByLanguage = new(() => new(null, Tr("automatic")));
    public static IReadOnlyList<PlatformOption> Options => OptionsByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<PlatformOption>> OptionsByLanguage = new(() =>
        [Automatic, .. DeviceList.Ids.Distinct(StringComparer.OrdinalIgnoreCase).Select(id => new PlatformOption(id, id))]);

    public override string ToString() => Label;
}

/// <summary>A device in the list.</summary>
public sealed partial class TargetItem(Target target, bool fromDiscovery, string? listedPlatform = null) : ObservableObject
{
    private bool _selected;

    public Target Target { get; private set; } = target;
    public bool FromDiscovery { get; private set; } = fromDiscovery;

    /// <summary>Is read (checkbox). A change via the UI counts as a decision of the technician.</summary>
    public bool Selected
    {
        get => _selected;
        set
        {
            if (SetProperty(ref _selected, value)) Touched = true;
        }
    }

    /// <summary>Selected or deselected by the technician: automatic selection then leaves the row alone.</summary>
    public bool Touched { get; private set; }

    internal void AutoSelect(bool value) => SetProperty(ref _selected, value, nameof(Selected));

    /// <summary>Suggestion from the customer profile: counts like a choice of the technician until they change it.</summary>
    internal void Suggest(bool value)
    {
        SetProperty(ref _selected, value, nameof(Selected));
        Touched = true;
    }

    /// <summary>Not yet known in the customer profile (in the list for the first time).</summary>
    public bool IsNew { get; internal set; }
    /// <summary>What the customer profile suggested for the row ("new", "platform from profile", "deselected per
    /// profile").</summary>
    public string ProfileNote { get; internal set; } = "";

    /// <summary>Marked in the list (for "marked devices only" profiles); set by the UI from the row selection.</summary>
    [ObservableProperty] public partial bool IsMarked { get; set; }

    /// <summary>Platform from the list under "Advanced" (with port or controller ID); the selection is then disabled.</summary>
    public string? ListedPlatform { get; } = listedPlatform;
    public bool PlatformEditable => ListedPlatform is null;
    /// <summary>
    /// Platform chosen in the row. Null becomes "automatic": a selection in a reused table row can write back null when the
    /// data context changes.
    /// </summary>
    public PlatformOption Platform
    {
        get => _platform;
        set => SetProperty(ref _platform, value ?? PlatformOption.Automatic);
    }

    private PlatformOption _platform = PlatformOption.Automatic;

    public string Address => Target.Address;
    /// <summary>DNS name, otherwise NetBIOS name (display only; the connection uses <see cref="Target.ConnectName"/>).</summary>
    public string HostName => TargetFacts.NameOf(Target) ?? "";
    public string Ports => string.Join(", ", Target.OpenPorts);
    public string Mac => TargetFacts.MacOf(Target) ?? "";
    /// <summary>Vendor of the network card from the MAC.</summary>
    public string Vendor => TargetFacts.VendorOf(Target) ?? "";
    public string Ping => TargetFacts.PingText(Target);
    /// <summary>Detected product (Redfish, SSH) and further characteristics from discovery (TTL, NetBIOS, certificate, web
    /// server).</summary>
    public string Details => string.Join(" · ", new[]
    {
        Target.Fingerprint("redfish.vendor") is { } v ? $"{v} {Target.Fingerprint("redfish.product")}".Trim() : Target.Fingerprint("ssh.banner"),
        TargetFacts.Summary(Target),
    }.Where(x => !string.IsNullOrEmpty(x)));

    /// <summary>Kind and group after applying the platform.</summary>
    public string Kind { get; private set; } = KindLabel(target.Kind);
    public string Group { get; private set; } = GroupLabel(target.Kind);
    /// <summary>Order of the groups: servers first, unrecognized last.</summary>
    public int GroupOrder { get; private set; } = GroupRank(target.Kind);
    /// <summary>Sort key within the group (IPv4 numerically, then IPv6, then names), see <see cref="AddressSort"/>.</summary>
    public string OrderKey { get; } = AddressSort.SortKey(target.Address);
    /// <summary>Is read with the entered profiles (otherwise only listed).</summary>
    public bool Supported { get; private set; }
    /// <summary>What it is read with (profile names) or "missing".</summary>
    public string Access { get; private set; } = "";
    /// <summary>What the device needs (AccessNeeds).</summary>
    public string Needs { get; private set; } = "";
    /// <summary>How the required account is set up (data sheet); only for devices without access, otherwise empty.</summary>
    public string Setup { get; private set; } = "";

    /// <summary>New data from discovery for an already listed row.</summary>
    internal void Update(Target target)
    {
        Target = target;
        FromDiscovery = true;
        OnPropertyChanged(nameof(HostName));
        OnPropertyChanged(nameof(Ports));
        OnPropertyChanged(nameof(Mac));
        OnPropertyChanged(nameof(Vendor));
        OnPropertyChanged(nameof(Ping));
        OnPropertyChanged(nameof(Details));
    }

    internal void SetAccess(Target effective, IReadOnlyList<CollectJob> jobs, string needs, IReadOnlyList<AccessGuide> guides)
    {
        Kind = KindLabel(effective.Kind);
        Group = GroupLabel(effective.Kind);
        GroupOrder = GroupRank(effective.Kind);
        Supported = jobs.Count > 0;
        Access = jobs.Count == 0 ? Tr("missing")
            : string.Join(", ", jobs.Select(j => j.Credentials.FirstOrDefault()?.Name ?? Tr("signed-in account")).Distinct());
        Needs = needs;
        Setup = jobs.Count > 0 ? "" : string.Join("\n", guides.Select(g => $"{g.Title}: {AccessCatalog.PlainSetup(g)}"));
        OnPropertyChanged(nameof(Kind));
        OnPropertyChanged(nameof(Group));
        OnPropertyChanged(nameof(GroupOrder));
        OnPropertyChanged(nameof(Supported));
        OnPropertyChanged(nameof(Access));
        OnPropertyChanged(nameof(Needs));
        OnPropertyChanged(nameof(Setup));
    }

    private static string KindLabel(TargetKind kind) => TargetFacts.KindLabel(kind);

    /// <summary>Groups of the list.</summary>
    private static string GroupLabel(TargetKind kind) => kind switch
    {
        TargetKind.Windows => Tr("Windows servers"),
        TargetKind.Linux => "Linux",
        TargetKind.Hypervisor => Tr("Virtualization"),
        TargetKind.Bmc => Tr("Management boards"),
        TargetKind.Storage => Tr("Storage systems"),
        TargetKind.NetworkDevice => Tr("Network devices and firewalls"),
        TargetKind.Ups => Tr("UPS"),
        _ => Tr("Not recognized"),
    };

    private static int GroupRank(TargetKind kind) => kind switch
    {
        TargetKind.Windows => 1,
        TargetKind.Linux => 2,
        TargetKind.Hypervisor => 3,
        TargetKind.Bmc => 4,
        TargetKind.Storage => 5,
        TargetKind.NetworkDevice => 6,
        TargetKind.Ups => 7,
        _ => 8,
    };
}
