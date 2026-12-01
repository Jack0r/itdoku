using System.Collections.ObjectModel;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

public enum WizardStep { Project, Preflight, Credentials, Targets, Run, Result }

/// <summary>
/// Ablauf des Assistenten: Projekt → Vorabprüfung → Zugangsdaten → Ziele → Lauf → Ergebnis.
/// Kennwörter kommen nur als SecureString herein (aus PasswordBox.SecurePassword) und werden nie als string gehalten.
/// </summary>
public sealed partial class WizardViewModel : ObservableObject, IDisposable
{
    /// <summary>Obergrenze der angezeigten Meldungen; das vollständige Protokoll steht in run.log.</summary>
    internal const int MaxEvents = 2000;

    private readonly IRunEngine _engine;
    private readonly IShell _shell;
    private readonly Func<Action<RunEvent>, IProgress<RunEvent>> _progressFactory;
    private ProjectDefinition? _project;
    private IRunHandle? _run;
    private CancellationTokenSource? _cts;
    /// <summary>Zählt Läufe hoch; Fortschrittsmeldungen eines geschlossenen Laufs (Progress stellt verzögert zu) werden verworfen.</summary>
    private int _generation;
    /// <summary>Kein Zielbereich angegeben: es gilt nur der eigene Rechner (127.0.0.1 wurde ergänzt).</summary>
    private bool _localOnly;

    /// <param name="progressFactory">Standard: <see cref="Progress{T}"/> (meldet im UI-Thread, in dem der Schritt gestartet wurde).</param>
    public WizardViewModel(IRunEngine engine, IShell shell, Func<Action<RunEvent>, IProgress<RunEvent>>? progressFactory = null)
    {
        _engine = engine;
        _shell = shell;
        _progressFactory = progressFactory ?? (a => new Progress<RunEvent>(a));
        var defaults = new ProjectDefinition();
        Parallelism = defaults.Parallelism;
        ConnectionTimeoutSeconds = defaults.ConnectionTimeoutSeconds;
        CollectorTimeoutMinutes = defaults.CollectorTimeoutMinutes;
        UpsRuntimeMinutes = defaults.Ups.RuntimeMinutes;
        UpsLoadPercent = defaults.Ups.LoadPercent;
        UpsBatteryAgeYears = defaults.Ups.BatteryAgeYears;
        UplinkMacs = defaults.Map.UplinkMacs;
    }

    // ---------- Ablauf ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StepNumber))]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(DiscoverCommand))]
    public partial WizardStep Step { get; set; }

    public int StepNumber => (int)Step + 1;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(CancelCommand), nameof(DiscoverCommand), nameof(NewRunCommand))]
    public partial bool IsBusy { get; set; }

    /// <summary>Meldung zum aktuellen Schritt (Eingabefehler, blockierende Prüfung).</summary>
    [ObservableProperty]
    public partial string? Error { get; set; }

    private bool CanGoNext() => !IsBusy && Step is not (WizardStep.Run or WizardStep.Result);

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
                    Error = "Die Vorabprüfung hat einen Fehler gemeldet. Bitte beheben (z. B. anderen Ausgabeordner wählen) und zurückgehen.";
                    return;
                }
                Step = WizardStep.Credentials;
                break;
            case WizardStep.Credentials:
                Step = WizardStep.Targets;
                await PrepareTargetsAsync();
                break;
            case WizardStep.Targets:
                if (!Targets.Any(t => t.Selected) && _project!.RvToolsFiles.Count == 0)
                {
                    Error = "Kein System ausgewählt.";
                    return;
                }
                Step = WizardStep.Run;
                await RunCollectionAsync();
                break;
        }
    }

    private bool CanGoBack() => !IsBusy && Step is WizardStep.Preflight or WizardStep.Credentials or WizardStep.Targets;

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        Error = null;
        Step = Step - 1;
        if (Step == WizardStep.Project)
        {
            // Bereiche können sich ändern: der Lauf (Zielbereich, Ordner) wird neu angelegt.
            CloseRun();
            Targets.Clear();
        }
    }

    private bool CanCancel() => IsBusy && _cts is not null;

    /// <summary>Bricht Suche oder Lauf ab; bereits gelesene Daten bleiben erhalten und kommen ins Dokument.</summary>
    [RelayCommand(CanExecute = nameof(CanCancel))]
    private void Cancel() => _cts?.Cancel();

    /// <summary>
    /// Zum Beenden während eines Laufs: abbrechen und warten, bis Suche oder Lauf (samt Bericht) fertig sind,
    /// damit Ablage, Audit-Log und Kennwörter nicht freigegeben werden, solange Abfragen sie noch nutzen.
    /// Liefert false, wenn das Zeitlimit abgelaufen ist.
    /// </summary>
    public async Task<bool> StopAsync(TimeSpan timeout)
    {
        _cts?.Cancel();
        var work = Task.WhenAll(NextCommand.ExecutionTask ?? Task.CompletedTask, DiscoverCommand.ExecutionTask ?? Task.CompletedTask);
        var finished = await Task.WhenAny(work, Task.Delay(timeout));
        return finished == work;
    }

    // ---------- 1. Projekt ----------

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

    /// <summary>SNMP-Mitschnitt; gilt nur für diesen Lauf (ein neuer Lauf beginnt wieder ohne).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowVendorTreeWarning))]
    public partial SnmpCaptureOption SnmpCapture { get; set; } = SnmpCaptureOption.Default;

    public bool ShowVendorTreeWarning => SnmpCapture.Value == SnmpCaptureMode.VendorTree;

    /// <summary>Linux: sudo -n für die Lesebefehle des Skripts; gilt nur für diesen Lauf (Standard aus).</summary>
    [ObservableProperty] public partial bool LinuxSudo { get; set; }

    /// <summary>Fest eingetragene Netzwerkgeräte für die SSH-CLI, je Eintrag „Adresse=Plattform“.</summary>
    [ObservableProperty] public partial string NetworkDevicesText { get; set; } = "";

    /// <summary>Hinweis mit den Kurznamen der Plattformen.</summary>
    public string NetworkDevicesHint => $"Plattformen: {string.Join(", ", DeviceList.Ids)}. Beispiel: 10.0.0.2=aruba-cx, 10.0.0.50=hpe-msa, "
                                        + "10.0.0.1=fortigate, 10.0.0.5=unifi, 10.0.0.6=omada, 10.0.0.7=aruba-os8, 10.0.0.9=cisco-9800. Firewalls und WLAN-Controller optional mit Port (10.0.0.1=sophos:4444, "
                                        + "10.0.0.5=unifi:8443); Standard 443, Sophos 4444, Omada 8043, Aruba 4343. Omada-ID, falls der Controller sie nicht ohne Anmeldung "
                                        + "nennt: 10.0.0.6=omada:443@<Omada-ID>.";

    [RelayCommand]
    private void PickOutputDirectory()
    {
        if (_shell.PickFolder(OutputDirectory) is { } folder) OutputDirectory = folder;
    }

    /// <summary>RVTools-Exporte, die zusätzlich übernommen werden (vollständige Pfade).</summary>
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
    /// Gespeicherte TLS-Zertifikate und SSH-Host-Schlüssel des Kunden (unter „Erweitert“). Vergessen nur nach einem bekannten
    /// Wechsel (Firmware-Update, neues Zertifikat, HA-Partner): Beim nächsten Kontakt gilt das Gerät wieder als neu.
    /// </summary>
    public ObservableCollection<KnownPeerItem> KnownPeerItems { get; } = [];

    [ObservableProperty] public partial string KnownPeersStatus { get; set; } = "";

    // Die Liste gehört zu Kunde und Ausgabeordner, aus denen sie geladen wurde: Ändert sich einer, sonst träfe „Vergessen“
    // dieselben Adressen beim anderen Kunden.
    partial void OnCustomerChanged(string value) => ClearKnownPeers();

    partial void OnOutputDirectoryChanged(string value) => ClearKnownPeers();

    private void ClearKnownPeers()
    {
        if (KnownPeerItems.Count == 0) return;
        KnownPeerItems.Clear();
        KnownPeersStatus = "Kunde oder Ausgabeordner geändert: bitte neu anzeigen.";
    }

    [RelayCommand]
    private void LoadKnownPeers() => KnownPeersStatus = ReloadKnownPeers();

    private string ReloadKnownPeers()
    {
        KnownPeerItems.Clear();
        if (string.IsNullOrWhiteSpace(Customer) || string.IsNullOrWhiteSpace(OutputDirectory)) return "Zuerst Kunde und Ausgabeordner angeben.";
        try
        {
            foreach (var peer in KnownPeers.List(OutputDirectory.Trim(), Customer.Trim())) KnownPeerItems.Add(new KnownPeerItem(peer));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or ArgumentException)
        {
            return "Nicht lesbar: " + ex.Message;
        }
        return KnownPeerItems.Count == 0 ? "Für diesen Kunden ist nichts gespeichert." : $"{KnownPeerItems.Count} gespeichert.";
    }

    [RelayCommand]
    private void ForgetKnownPeers()
    {
        // Ein laufender Lauf hält seine Einträge im Speicher und schriebe vergessene zurück.
        if (IsBusy) return;
        var chosen = KnownPeerItems.Where(p => p.IsSelected).Select(p => p.Peer).ToList();
        if (chosen.Count == 0)
        {
            KnownPeersStatus = "Nichts ausgewählt.";
            return;
        }
        var list = string.Join("\n", chosen.Select(p => $"{p.Kind} {p.Key}"));
        if (!_shell.Confirm($"Diese Einträge des Kunden „{Customer.Trim()}“ vergessen?\n\n{list}\n\nBeim nächsten Kontakt gelten die Geräte wieder als neu und werden "
                            + "ungeprüft gespeichert. Nur bei bekanntem Wechsel (Firmware-Update, neues Zertifikat, HA-Partner)."))
            return;
        string done;
        try
        {
            done = $"{KnownPeers.Forget(OutputDirectory.Trim(), Customer.Trim(), chosen)} vergessen. ";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or ArgumentException)
        {
            KnownPeersStatus = "Nicht gespeichert: " + ex.Message;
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
            RvToolsFiles = [.. RvToolsFiles],
        };
        var manual = RunPlanning.SplitList(ManualTargetsText);
        var errors = RunPlanning.Validate(project, manual).ToList();
        // Nur RVTools-Import braucht weder Suche noch Systeme.
        if (!UseDiscovery && manual.Count == 0 && RvToolsFiles.Count == 0)
            errors.Add("Ohne Suche bitte mindestens ein System eingeben.");
        if (errors.Count > 0)
        {
            Error = string.Join(Environment.NewLine, errors);
            return false;
        }
        _project = project;
        _localOnly = RunPlanning.SplitList(RangesText).Count == 0;
        return true;
    }

    // ---------- 2. Vorabprüfung ----------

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
            // Im Zweifel sperren: eine Prüfung, die nicht laufen konnte, gilt als Fehler.
            PreflightResults.Add(new PreflightResult("Vorabprüfung", CheckStatus.Error, ex.Message));
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ---------- 3. Zugangsdaten ----------

    public ObservableCollection<CredentialItem> Credentials { get; } = [];
    [ObservableProperty] public partial string NewProfileName { get; set; } = "";
    [ObservableProperty] public partial string NewUserName { get; set; } = "";
    [ObservableProperty] public partial PurposeOption? NewPurpose { get; set; } = PurposeOption.Options[0];

    /// <summary>Art des neuen Profils: Benutzer und Kennwort, Proxmox-API-Token, SNMPv3 oder SNMPv2c-Community.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewIsToken), nameof(NewIsPassword), nameof(NewIsSnmpV3), nameof(NewIsCommunity), nameof(NewHasUser),
        nameof(NewUserLabel), nameof(NewSecretLabel), nameof(NewIsSshKey), nameof(NewShowsEnable), nameof(NewIsApiKey))]
    public partial KindOption NewKind { get; set; } = KindOption.Options[0];

    /// <summary>SSH-Schlüssel: Linux (bisher fest) oder Netzwerkgeräte.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewShowsEnable))]
    public partial PurposeOption NewSshPurpose { get; set; } = PurposeOption.SshOptions[0];

    /// <summary>Netzwerkgeräte-Profil: optionales enable-Kennwort anbieten.</summary>
    public bool NewShowsEnable => NewKind.Value switch
    {
        CredentialKind.UserPassword => NewPurpose?.Value == CredentialPurpose.Network,
        CredentialKind.SshKey => NewSshPurpose.Value == CredentialPurpose.Network,
        _ => false,
    };

    partial void OnNewPurposeChanged(PurposeOption? value) => OnPropertyChanged(nameof(NewShowsEnable));

    [ObservableProperty] public partial SnmpAuthOption NewSnmpAuth { get; set; } = SnmpAuthOption.Default;
    [ObservableProperty] public partial SnmpPrivOption NewSnmpPriv { get; set; } = SnmpPrivOption.Default;

    public bool NewIsToken => NewKind.Value == CredentialKind.ApiToken;
    /// <summary>Benutzer und Kennwort (nur dann gibt es eine Zweck-Auswahl).</summary>
    public bool NewIsPassword => NewKind.Value == CredentialKind.UserPassword;
    public bool NewIsSnmpV3 => NewKind.Value == CredentialKind.SnmpV3;
    public bool NewIsCommunity => NewKind.Value == CredentialKind.SnmpCommunity;
    public bool NewIsSshKey => NewKind.Value == CredentialKind.SshKey;
    public bool NewIsApiKey => NewKind.Value == CredentialKind.ApiKey;

    /// <summary>API-Schlüssel: für welche Plattform (ein Schlüssel geht nie an Geräte eines anderen Herstellers); der Zweck folgt daraus.</summary>
    public IReadOnlyList<ApiKeyPlatform> KeyPlatforms { get; } = ApiKeyPlatforms.All;
    [ObservableProperty] public partial ApiKeyPlatform NewKeyPlatform { get; set; } = ApiKeyPlatforms.All[0];

    /// <summary>SSH-Schlüssel: Pfad zur privaten Schlüsseldatei auf diesem Rechner.</summary>
    [ObservableProperty] public partial string NewKeyFile { get; set; } = "";
    /// <summary>Eine Community und ein API-Schlüssel haben keinen Benutzer.</summary>
    public bool NewHasUser => !NewIsCommunity && NewKind.Value != CredentialKind.ApiKey;
    public string NewUserLabel => NewKind.Value switch
    {
        CredentialKind.ApiToken => "Token-ID (benutzer@realm!name)",
        CredentialKind.SnmpV3 => "SNMPv3-Benutzer",
        CredentialKind.SshKey => "SSH-Benutzer",
        _ => "Benutzer (DOMÄNE\\name)",
    };
    public string NewSecretLabel => NewKind.Value switch
    {
        CredentialKind.ApiToken => "Secret (UUID)",
        CredentialKind.SnmpV3 => "Auth-Passphrase",
        CredentialKind.SnmpCommunity => "Community",
        CredentialKind.SshKey => "Passphrase (leer, wenn keine)",
        CredentialKind.ApiKey => "API-Schlüssel",
        _ => "Kennwort",
    };

    /// <summary>
    /// Fügt ein Profil hinzu. Kennwort, Token-Secret bzw. Passphrasen übernimmt die Oberfläche direkt aus den
    /// PasswordBoxen; das Profil behält eigene, schreibgeschützte Kopien. Die übergebenen Kopien gibt der Aufrufer frei.
    /// </summary>
    /// <param name="privacy">SNMPv3: Privacy-Passphrase; sonst ohne Bedeutung.</param>
    /// <param name="enable">Netzwerkgeräte: optionales enable-Kennwort; sonst ohne Bedeutung.</param>
    public bool AddCredential(SecureString password, SecureString? privacy = null, SecureString? enable = null)
    {
        Error = null;
        var kind = NewKind.Value;
        // Tokens gibt es nur bei Proxmox, SNMP nur an Netzwerkgeräten: Der Zweck steht damit fest, die Auswahl gilt nicht.
        var purpose = kind switch
        {
            CredentialKind.ApiToken => CredentialPurpose.Virtualization,
            CredentialKind.ApiKey => NewKeyPlatform.Purpose,
            CredentialKind.SshKey => NewSshPurpose.Value,
            CredentialKind.UserPassword => NewPurpose?.Value ?? CredentialPurpose.All,
            _ => CredentialPurpose.All,
        };
        var name = NewProfileName.Trim();
        // Ein API-Schlüssel hat keinen Benutzer; das Feld trägt die Plattform, an die er gehen darf.
        var user = kind switch { CredentialKind.SnmpCommunity => "", CredentialKind.ApiKey => NewKeyPlatform.Id, _ => NewUserName.Trim() };
        if (name.Length == 0) name = kind switch { CredentialKind.SnmpCommunity => "SNMP-Community", CredentialKind.ApiKey => $"{NewKeyPlatform.Family} (API-Schlüssel)", _ => user };
        var candidate = new CredentialProfile
        {
            Name = name, Kind = kind, UserName = user.Length == 0 ? null : user, Purpose = purpose,
            KeyFile = kind == CredentialKind.SshKey ? NewKeyFile.Trim().Trim('"') : null,
            SnmpAuth = kind == CredentialKind.SnmpV3 ? NewSnmpAuth.Value : SnmpAuthProtocol.None,
            SnmpPriv = kind == CredentialKind.SnmpV3 ? NewSnmpPriv.Value : SnmpPrivProtocol.None,
            // Firewalls und WLAN-Controller: Schlüssel bzw. Kennwort prüft der Katalog wie beim Verbinden (nur lesend, der Aufrufer gibt es frei).
            Secret = purpose is CredentialPurpose.Firewall or CredentialPurpose.Wlan ? password : null,
        };
        var problem = CredentialProblem(kind, name, user, password, privacy) ?? CollectorCatalog.ProfileProblem(candidate);
        if (problem is not null)
        {
            Error = problem;
            return false;
        }
        var secret = password.Copy();
        secret.MakeReadOnly();
        SecureString? enableSecret = null;
        if (purpose == CredentialPurpose.Network && enable is { Length: > 0 })
        {
            enableSecret = enable.Copy();
            enableSecret.MakeReadOnly();
        }
        SecureString? privacySecret = null;
        if (kind == CredentialKind.SnmpV3)
        {
            privacySecret = privacy!.Copy();
            privacySecret.MakeReadOnly();
        }
        Credentials.Add(new CredentialItem(new CredentialProfile
        {
            Name = name, Kind = kind, UserName = candidate.UserName, Secret = secret, PrivacySecret = privacySecret, Purpose = purpose,
            SnmpAuth = candidate.SnmpAuth, SnmpPriv = candidate.SnmpPriv, KeyFile = candidate.KeyFile, EnableSecret = enableSecret,
        }));
        NewProfileName = "";
        NewUserName = "";
        NewKeyFile = "";
        // Zweck bewusst stehen lassen: Wer mehrere BMC-Konten einträgt, soll keines versehentlich auf „Alle“ stehen haben.
        return true;
    }

    /// <summary>Pflichtfelder und Geheimnisse je Art; Benutzer und Verfahren prüft danach der Katalog.</summary>
    private string? CredentialProblem(CredentialKind kind, string name, string user, SecureString password, SecureString? privacy)
    {
        var duplicateName = Credentials.Any(c => string.Equals(c.Profile.Name, name, StringComparison.OrdinalIgnoreCase))
            ? $"Ein Profil '{name}' gibt es schon." + (kind == CredentialKind.SnmpCommunity ? " Bitte einen Profilnamen angeben." : "")
            : null;
        switch (kind)
        {
            case CredentialKind.ApiToken:
                return user.Length == 0 ? $"Token-ID fehlt (z. B. {ProxmoxTokens.Example})."
                    : password.Length == 0 ? "Secret fehlt."
                    : !ProxmoxTokens.IsValidSecret(password) ? ProxmoxTokens.SecretProblem
                    : duplicateName
                    ?? ProxmoxTokens.DuplicateProblem(Credentials.Where(c => c.Profile.Kind == CredentialKind.ApiToken).Select(c => c.Profile.UserName), user);
            case CredentialKind.SnmpV3:
                return user.Length == 0 ? "SNMPv3-Benutzer fehlt."
                    : password.Length == 0 ? "Auth-Passphrase fehlt."
                    : privacy is null || privacy.Length == 0 ? "Privacy-Passphrase fehlt."
                    : !SnmpProfiles.IsValidPassphrase(password) || !SnmpProfiles.IsValidPassphrase(privacy) ? SnmpProfiles.PassphraseProblem
                    : duplicateName;
            case CredentialKind.SshKey:
                // Die Passphrase darf leer sein (Schlüssel ohne Passphrase); Datei und Zweck prüft der Katalog.
                return user.Length == 0 ? "SSH-Benutzer fehlt." : duplicateName;
            case CredentialKind.ApiKey:
                return password.Length == 0 ? "API-Schlüssel fehlt."
                    : duplicateName is not null ? duplicateName + " Bitte einen Profilnamen angeben."
                    : null;
            case CredentialKind.SnmpCommunity:
                return password.Length == 0 ? "Community fehlt."
                    // Der Profilname steht in Protokoll, Rohdaten und Dokument.
                    : CredentialProfile.SecretEquals(password, name) ? "Profilname ist gleich der Community. Bitte einen anderen Namen wählen."
                    : duplicateName;
            default:
                return user.Length == 0 ? "Benutzername fehlt (z. B. FIRMA\\admin oder admin@firma.local)."
                    : password.Length == 0 ? "Kennwort fehlt."
                    : duplicateName;
        }
    }

    [RelayCommand]
    private void RemoveCredential(CredentialItem? item)
    {
        if (item is null || !Credentials.Remove(item)) return;
        item.Profile.DisposeSecrets();
    }

    // ---------- 4. Ziele ----------

    public ObservableCollection<TargetItem> Targets { get; } = [];
    [ObservableProperty] public partial string AddTargetText { get; set; } = "";

    private async Task PrepareTargetsAsync()
    {
        if (!TryEnsureRun()) return;
        foreach (var t in RunPlanning.ManualTargets(RunPlanning.SplitList(ManualTargetsText)))
            AddTargetIfNew(t, selected: true);
        // Reiner localhost-Lauf: keine Suche in 127.0.0.1, sonst stünde derselbe Rechner zweimal in der Liste.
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
            var found = await Task.Run(() => run.DiscoverAsync(ct), ct);
            foreach (var t in found)
                AddTargetIfNew(t, selected: IsRead(t), fromDiscovery: true);
            if (found.Count == 0) Error = "In den Bereichen wurde kein System gefunden.";
        }
        catch (OperationCanceledException)
        {
            Error = "Suche abgebrochen.";
        }
        catch (Exception ex)
        {
            // z. B. Ausgabeordner nicht mehr schreibbar (Stick abgezogen): anzeigen, Assistent bleibt bedienbar.
            Error = "Suche fehlgeschlagen: " + ex.Message;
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
        // Gleiche Regel wie im Projektschritt: ohne Zielbereich nur der eigene Rechner.
        if (_localOnly && entries.Any(e => !RunPlanning.IsAllowedWithoutRange(e)))
        {
            Error = "Ohne Zielbereich ist nur der eigene Rechner möglich. Für weitere Systeme im Projektschritt einen Bereich angeben.";
            return;
        }
        foreach (var t in RunPlanning.ManualTargets(entries))
            AddTargetIfNew(t, selected: true);
        AddTargetText = "";
    }

    [RelayCommand]
    private void SelectAll(bool selected)
    {
        foreach (var t in Targets) t.Selected = selected;
    }

    private void AddTargetIfNew(Target target, bool selected, bool fromDiscovery = false)
    {
        if (Targets.Any(t => string.Equals(t.Target.Address, target.Address, StringComparison.OrdinalIgnoreCase))) return;
        Targets.Add(new TargetItem(target, fromDiscovery, IsRead(target)) { Selected = selected });
    }

    /// <summary>
    /// Ob mit den eingetragenen Profilen ein Collector das Ziel liest. Nicht nur „irgendein Collector passt“: SNMP passt auf
    /// jedes nicht erkannte System, ohne SNMP-Profil würde dort aber nichts gelesen.
    /// </summary>
    private bool IsRead(Target target) => CollectorCatalog.Plan([target], Credentials.Select(c => c.Profile).ToList()).Count > 0;

    // ---------- 5. Lauf ----------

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
        // Fortschritt der Suche (z. B. 254 von 256 Adressen) nicht in den Lauf übernehmen.
        Events.Clear();
        Completed = 0;
        Total = 0;
        _cts = new CancellationTokenSource();
        CancelCommand.NotifyCanExecuteChanged();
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
                outputs = await Task.Run(() => run.CollectAsync(targets, profiles, ct, deselected), ct);
            }
            catch (OperationCanceledException)
            {
                cancelled = true;
            }
            catch (Exception ex)
            {
                // Unerwarteter Fehler (z. B. Stick abgezogen): trotzdem versuchen, das Gelesene ins Dokument zu bringen.
                problem = "Der Lauf wurde wegen eines Fehlers beendet: " + ex.Message;
            }
            finally
            {
                DisposeCts();
            }

            try
            {
                // Auch nach einem Abbruch: Was gelesen wurde, kommt ins Dokument.
                Report = await Task.Run(run.WriteReport);
                Summary = Summarize(outputs, cancelled, problem);
            }
            catch (Exception ex)
            {
                Summary = (problem is null ? "" : problem + " ") + "Das Dokument konnte nicht geschrieben werden: " + ex.Message;
            }
            RunDirectory = run.Directory;
        }
        finally
        {
            // Der Assistent darf nie im Lauf-Schritt hängen bleiben.
            IsBusy = false;
            Step = WizardStep.Result;
        }
    }

    private static string Summarize(IReadOnlyList<CollectorOutput>? outputs, bool cancelled, string? problem)
    {
        // Bei Abbruch oder Fehler liefert der Runner keine Ergebnisliste; Zahlen wären dann falsch (0/0/0/0).
        if (outputs is null)
            return (problem ?? "Lauf abgebrochen.") + " Was bis dahin gelesen wurde, steht im Dokument; Einzelheiten in run.log.";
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

    // ---------- 6. Ergebnis ----------

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenWordCommand), nameof(OpenHtmlCommand))]
    public partial ReportFiles? Report { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenFolderCommand))]
    public partial string? RunDirectory { get; set; }

    [ObservableProperty] public partial string Summary { get; set; } = "";

    private bool HasReport() => Report is not null;
    private bool HasRunDirectory() => RunDirectory is not null;

    [RelayCommand(CanExecute = nameof(HasReport))]
    private void OpenWord() => OpenInRun(Report!.Word, ".docx");

    [RelayCommand(CanExecute = nameof(HasReport))]
    private void OpenHtml() => OpenInRun(Report!.Html, ".html");

    [RelayCommand(CanExecute = nameof(HasRunDirectory))]
    private void OpenFolder() => OpenInRun(RunDirectory!, null);

    /// <summary>
    /// Öffnet nur den eigenen Laufordner oder ein Dokument darin mit erwarteter Endung,
    /// damit später kein beliebiger Pfad (etwa aus Rohdaten) an die Shell gelangt.
    /// </summary>
    private void OpenInRun(string path, string? extension)
    {
        if (RunDirectory is null) return;
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(RunDirectory));
        var full = Path.GetFullPath(path);
        var allowed = extension is null
            ? string.Equals(full, root, StringComparison.OrdinalIgnoreCase)
            : full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
              && string.Equals(Path.GetExtension(full), extension, StringComparison.OrdinalIgnoreCase);
        if (allowed) _shell.Open(full);
    }

    private bool CanStartNew() => !IsBusy;

    /// <summary>Neuer Lauf: alles zurücksetzen, Kennwörter verwerfen.</summary>
    [RelayCommand(CanExecute = nameof(CanStartNew))]
    private void NewRun()
    {
        CloseRun();
        foreach (var c in Credentials)
        {
            c.Profile.DisposeSecrets();
        }
        Credentials.Clear();
        Targets.Clear();
        Events.Clear();
        PreflightResults.Clear();
        Report = null;
        RunDirectory = null;
        Summary = "";
        Completed = 0;
        Total = 0;
        CurrentActivity = "";
        Error = null;
        // Der Herstellerbaum liest mehr als sonst: nicht still in den nächsten Lauf übernehmen.
        SnmpCapture = SnmpCaptureOption.Default;
        // sudo kann beim Kunden Sicherheits-Mails auslösen: ebenfalls nur für den Lauf, für den es gewählt wurde.
        LinuxSudo = false;
        Step = WizardStep.Project;
    }

    // ---------- Hilfen ----------

    /// <summary>Legt den Lauf (Ordner, project.json, Audit-Log) beim ersten Bedarf an; Fehler erscheinen im Assistenten.</summary>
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
            Error = "Der Lauf konnte nicht angelegt werden: " + ex.Message;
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
        _cts?.Cancel();
        DisposeCts();
        CloseRun();
        foreach (var c in Credentials)
        {
            c.Profile.DisposeSecrets();
        }
    }
}

/// <summary>Ein Zugangsprofil in der Liste (ohne Kennwort-Anzeige).</summary>
public sealed class CredentialItem(CredentialProfile profile)
{
    public CredentialProfile Profile { get; } = profile;
    public string Name => Profile.Name;
    public string UserName => Profile.UserName ?? "";
    public string Purpose => Profile.Kind switch
    {
        CredentialKind.ApiToken => "Proxmox (API-Token)",
        CredentialKind.ApiKey => $"{ApiKeyPlatforms.Of(Profile)?.Family ?? "unbekannte Plattform"} (API-Schlüssel)",
        CredentialKind.SnmpV3 => "Netzwerkgeräte (SNMPv3)",
        CredentialKind.SnmpCommunity => "Netzwerkgeräte (SNMPv2c, unverschlüsselt)",
        CredentialKind.SshKey => Profile.Purpose switch
        {
            CredentialPurpose.Network => "Netzwerkgeräte (SSH-Schlüssel)",
            CredentialPurpose.Storage => "Speichersysteme (SSH-Schlüssel)",
            _ => "Linux (SSH-Schlüssel)",
        },
        _ => CredentialPurposes.Label(Profile.Purpose),
    } + (Profile.HasEnableSecret ? ", mit enable-Kennwort" : "");
}

/// <summary>Eintrag der Auswahl „Art“ im Zugangsdaten-Schritt.</summary>
public sealed record KindOption(CredentialKind Value, string Label)
{
    public static IReadOnlyList<KindOption> Options { get; } =
    [
        new(CredentialKind.UserPassword, "Benutzer und Kennwort"),
        new(CredentialKind.ApiToken, "API-Token (Proxmox)"),
        new(CredentialKind.SnmpV3, "SNMPv3 (Netzwerkgeräte)"),
        new(CredentialKind.SnmpCommunity, "SNMPv2c-Community"),
        new(CredentialKind.SshKey, "SSH-Schlüssel (Linux, Netzwerk, Speicher)"),
        new(CredentialKind.ApiKey, "API-Schlüssel (FortiGate, Palo Alto, UniFi, Omada)"),
    ];

    public override string ToString() => Label;
}

/// <summary>Auth-Verfahren für SNMPv3; Standard SHA-256 (siehe <see cref="SnmpProfiles.DefaultAuth"/>).</summary>
public sealed record SnmpAuthOption(SnmpAuthProtocol Value, string Label)
{
    public static IReadOnlyList<SnmpAuthOption> Options { get; } =
    [
        new(SnmpAuthProtocol.Sha256, "SHA-256"),
        new(SnmpAuthProtocol.Sha384, "SHA-384"),
        new(SnmpAuthProtocol.Sha512, "SHA-512"),
        new(SnmpAuthProtocol.Sha1, "SHA-1 (veraltet)"),
        new(SnmpAuthProtocol.Md5, "MD5 (veraltet)"),
    ];

    public static SnmpAuthOption Default { get; } = Options.Single(o => o.Value == SnmpProfiles.DefaultAuth);

    public override string ToString() => Label;
}

/// <summary>Privacy-Verfahren für SNMPv3; Standard AES-128 (siehe <see cref="SnmpProfiles.DefaultPriv"/>).</summary>
public sealed record SnmpPrivOption(SnmpPrivProtocol Value, string Label)
{
    public static IReadOnlyList<SnmpPrivOption> Options { get; } =
    [
        new(SnmpPrivProtocol.Aes128, "AES-128"),
        new(SnmpPrivProtocol.Aes192, "AES-192"),
        new(SnmpPrivProtocol.Aes256, "AES-256"),
        new(SnmpPrivProtocol.Des, "DES (veraltet)"),
    ];

    public static SnmpPrivOption Default { get; } = Options.Single(o => o.Value == SnmpProfiles.DefaultPriv);

    public override string ToString() => Label;
}

/// <summary>Eintrag der Auswahl „SNMP-Mitschnitt“.</summary>
public sealed record SnmpCaptureOption(SnmpCaptureMode Value, string Label)
{
    public static IReadOnlyList<SnmpCaptureOption> Options { get; } =
    [
        new(SnmpCaptureMode.Off, "Aus"),
        new(SnmpCaptureMode.Read, "Gelesene Werte"),
        new(SnmpCaptureMode.VendorTree, "Gelesene Werte und Herstellerbaum"),
    ];

    public static SnmpCaptureOption Default { get; } = Options[0];

    public override string ToString() => Label;
}

/// <summary>Eintrag der Zweck-Auswahl (Wert und Text an einer Stelle, siehe <see cref="CredentialPurposes"/>).</summary>
public sealed record PurposeOption(CredentialPurpose Value)
{
    public static IReadOnlyList<PurposeOption> Options { get; } = CredentialPurposes.Values.Select(p => new PurposeOption(p)).ToArray();

    /// <summary>Zwecke für SSH-Schlüssel; Linux zuerst (bisheriges Verhalten).</summary>
    public static IReadOnlyList<PurposeOption> SshOptions { get; } = [new(CredentialPurpose.Linux), new(CredentialPurpose.Network), new(CredentialPurpose.Storage)];
    public string Label => CredentialPurposes.Label(Value);
    public override string ToString() => Label;
}

/// <summary>Ein System in der Auswahl.</summary>
public sealed partial class TargetItem(Target target, bool fromDiscovery, bool supported = true) : ObservableObject
{
    public Target Target { get; } = target;
    public bool FromDiscovery { get; } = fromDiscovery;
    [ObservableProperty] public partial bool Selected { get; set; }

    public string Address => Target.Address;
    public string HostName => Target.HostName ?? "";
    public string Kind => Target.Kind switch
    {
        TargetKind.Windows => "Windows",
        TargetKind.Linux => "Linux",
        TargetKind.Bmc => "Server-Management (BMC)",
        TargetKind.NetworkDevice => "Netzwerkgerät",
        TargetKind.Hypervisor => "Hypervisor",
        TargetKind.Storage => "Storage",
        TargetKind.Ups => "USV",
        TargetKind.Printer => "Drucker",
        TargetKind.Other => "Sonstiges",
        _ => "unbekannt",
    };
    public string Ports => string.Join(", ", Target.OpenPorts);
    public string Details => Target.Fingerprint("redfish.vendor") is { } v ? $"{v} {Target.Fingerprint("redfish.product")}".Trim()
        : Target.Fingerprint("ssh.banner") ?? "";
    /// <summary>Wird mit den eingetragenen Profilen ausgelesen (sonst nur aufgelistet).</summary>
    public bool Supported { get; } = supported;
}
