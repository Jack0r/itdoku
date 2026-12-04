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

/// <summary>Was die Schrittanzeige zeigt: der aktuelle Schritt und ob die Redaktion ohne die Schritte davor geöffnet wurde.</summary>
public sealed record StepView(WizardStep Step, bool RedactionStandalone)
{
    /// <summary>"current", "done" oder "todo" für einen Schritt der Anzeige.</summary>
    public string StateOf(WizardStep step) =>
        Step == step ? "current"
        // Aus der Laufliste geöffnet: Projekt bis Ergebnis wurden in dieser Sitzung nicht durchlaufen.
        : RedactionStandalone && Step == WizardStep.Redaction ? "todo"
        : Step > step ? "done" : "todo";
}

/// <summary>
/// Ablauf des Assistenten: Projekt → Vorabprüfung → Geräte (Suche, Plattform und Zugangsdaten je Gerät) → Lauf → Ergebnis.
/// Kennwörter kommen nur als SecureString herein (aus PasswordBox.SecurePassword) und werden nie als string gehalten.
/// </summary>
public sealed partial class WizardViewModel : ObservableObject, IDisposable
{
    /// <summary>Obergrenze der angezeigten Meldungen; das vollständige Protokoll steht in run.log.</summary>
    internal const int MaxEvents = 2000;

    private readonly IRunEngine _engine;
    private readonly IShell _shell;
    private readonly Func<Action<RunEvent>, IProgress<RunEvent>> _progressFactory;
    private readonly Func<Action<Target>, IProgress<Target>> _targetProgressFactory;
    private ProjectDefinition? _project;
    private IRunHandle? _run;
    private CancellationTokenSource? _cts;
    /// <summary>Zählt Läufe hoch; Fortschrittsmeldungen eines geschlossenen Laufs (Progress stellt verzögert zu) werden verworfen.</summary>
    private int _generation;
    /// <summary>Kein Zielbereich angegeben: es gilt nur der eigene Rechner (127.0.0.1 wurde ergänzt).</summary>
    private bool _localOnly;

    /// <param name="progressFactory">Standard: <see cref="Progress{T}"/> (meldet im UI-Thread, in dem der Schritt gestartet wurde).</param>
    /// <param name="targetProgressFactory">Ebenso für Suchtreffer, die sofort in die Liste kommen.</param>
    /// <param name="profiles">Kundenprofile; Standard: kunde.json im Kundenordner.</param>
    /// <param name="vaults">Tresore der Kunden; Standard: kunde-tresor.json im Kundenordner.</param>
    public WizardViewModel(IRunEngine engine, IShell shell, Func<Action<RunEvent>, IProgress<RunEvent>>? progressFactory = null,
        Func<Action<Target>, IProgress<Target>>? targetProgressFactory = null, ICustomerProfiles? profiles = null, ICustomerVaults? vaults = null)
    {
        _engine = engine;
        _shell = shell;
        _profiles = profiles ?? new FileCustomerProfiles();
        _vaults = vaults ?? new FileCustomerVaults();
        _progressFactory = progressFactory ?? (a => new Progress<RunEvent>(a));
        _targetProgressFactory = targetProgressFactory ?? (a => new Progress<Target>(a));
        // Ein neues oder entferntes Profil ändert, welche Geräte gelesen werden können.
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

    // ---------- Ablauf ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StepNumber), nameof(StepView))]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(DiscoverCommand))]
    public partial WizardStep Step { get; set; }

    /// <summary>Redaktion aus der Laufliste geöffnet (nicht aus dem Ergebnis eines eben gelaufenen Laufs).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StepView))]
    public partial bool RedactionStandalone { get; set; }

    public StepView StepView => new(Step, RedactionStandalone);

    public int StepNumber => (int)Step + 1;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand), nameof(CancelCommand), nameof(DiscoverCommand), nameof(NewRunCommand),
        nameof(OpenRedactionCommand), nameof(CreateExcelCommand))]
    public partial bool IsBusy { get; set; }

    /// <summary>Meldung zum aktuellen Schritt (Eingabefehler, blockierende Prüfung).</summary>
    [ObservableProperty]
    public partial string? Error { get; set; }

    // Auch während der Tresor öffnet: Sonst startete ein Lauf ohne dessen Profile, die danach mitten in den Lauf kämen.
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
                    Error = "Die Vorabprüfung hat einen Fehler gemeldet. Bitte beheben (z. B. anderen Ausgabeordner wählen) und zurückgehen.";
                    return;
                }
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

    private bool CanGoBack() => !IsBusy && !VaultBusy && Step is WizardStep.Preflight or WizardStep.Targets;

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        Error = null;
        Step = Step - 1;
        if (Step == WizardStep.Project)
        {
            // Bereiche können sich ändern: der Lauf (Zielbereich, Ordner) wird neu angelegt.
            CloseRun();
            ClearTargets();
            // Profile nur für markierte Geräte hängen an Adressen dieser Liste. Mit anderem Kunden oder Bereich hätte dort
            // womöglich ein fremdes Gerät dieselbe IP und bekäme das Kennwort (statt der allgemeinen Profile): verwerfen.
            foreach (var item in Credentials.Where(c => c.Profile.RestrictTo is not null).ToList())
                RemoveCredential(item);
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

    /// <summary>Firmenvorlage (firma.json) des Ausgabeordners bearbeiten; gilt für alle künftigen Dokumente dieses Ordners.</summary>
    [RelayCommand]
    private async Task EditCompanyTemplateAsync()
    {
        var output = OutputDirectory.Trim();
        // Wie beim Kundenprofil: Ein Netzwerkordner wäre eine Anmeldung ohne Zielbereich-Prüfung.
        if (output.Length == 0 || !LocalPaths.IsLocal(output))
        {
            Error = "Firmenvorlage: Zuerst einen lokalen Ausgabeordner wählen (nicht im Netzwerk).";
            return;
        }
        Error = null;
        _shell.EditCompanyTemplate(await CompanyTemplateViewModel.LoadAsync(output, _shell));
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
    // Ebenso das geladene Kundenprofil.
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
        // Vorschläge gehören zum Kunden (DCs aus dessen Läufen).
        DnsSuggestions.Clear();
        DnsSuggestStatus = "";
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
            DnsServers = RunPlanning.SplitList(DnsServersText),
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

    // ---------- 3. Geräte: Zugangsdaten ----------

    public ObservableCollection<CredentialItem> Credentials { get; } = [];
    [ObservableProperty] public partial string NewProfileName { get; set; } = "";
    [ObservableProperty] public partial string NewUserName { get; set; } = "";
    [ObservableProperty] public partial PurposeOption? NewPurpose { get; set; } = PurposeOption.Options[0];

    /// <summary>Art des neuen Profils: Benutzer und Kennwort, Proxmox-API-Token, SNMPv3 oder SNMPv2c-Community.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewIsToken), nameof(NewIsPassword), nameof(NewIsSnmpV3), nameof(NewIsCommunity), nameof(NewHasUser),
        nameof(NewUserLabel), nameof(NewSecretLabel), nameof(NewIsSshKey), nameof(NewShowsEnable), nameof(NewIsApiKey), nameof(NewHints))]
    public partial KindOption NewKind { get; set; } = KindOption.Options[0];

    /// <summary>SSH-Schlüssel: Linux (bisher fest) oder Netzwerkgeräte.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewShowsEnable), nameof(NewHints))]
    public partial PurposeOption NewSshPurpose { get; set; } = PurposeOption.SshOptions[0];

    /// <summary>Netzwerkgeräte-Profil: optionales enable-Kennwort anbieten.</summary>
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

    /// <summary>Zweck, den das neue Profil bekommt: Tokens gibt es nur bei Proxmox, ein API-Schlüssel folgt seiner Plattform.</summary>
    private CredentialPurpose NewEffectivePurpose => NewKind.Value switch
    {
        CredentialKind.ApiToken => CredentialPurpose.Virtualization,
        CredentialKind.ApiKey => NewKeyPlatform.Purpose,
        CredentialKind.SshKey => NewSshPurpose.Value,
        CredentialKind.UserPassword => NewPurpose?.Value ?? CredentialPurpose.All,
        _ => CredentialPurpose.All,
    };

    /// <summary>
    /// Hinweise zur gewählten Art und zum Zweck aus dem <see cref="AccessCatalog"/>: wohin das Profil geht, dann je passendem
    /// System das nötige Konto (dieselben Texte wie „braucht: …“ in der Liste und im Datenblatt).
    /// </summary>
    public IReadOnlyList<string> NewHints
    {
        get
        {
            var kind = NewKind.Value;
            var purpose = NewEffectivePurpose;
            var platform = kind == CredentialKind.ApiKey ? NewKeyPlatform.Id : null;
            return [.. AccessCatalog.KindNotes(kind, purpose), .. AccessCatalog.ForProfile(kind, purpose, platform)
                // Ein Schlüssel gehört zu genau einer Plattform: Dort hilft die ganze Anleitung (wo man ihn erzeugt), sonst die Kurzangabe je System.
                .Select(g => $"{g.Title}: {(kind == CredentialKind.ApiKey ? AccessCatalog.PlainSetup(g) : g.Account)}")];
        }
    }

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
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewHints))]
    public partial ApiKeyPlatform NewKeyPlatform { get; set; } = ApiKeyPlatforms.All[0];

    /// <summary>SSH-Schlüssel: Pfad zur privaten Schlüsseldatei auf diesem Rechner.</summary>
    [ObservableProperty] public partial string NewKeyFile { get; set; } = "";

    /// <summary>Neues Profil nur für die in der Liste markierten Geräte (sonst für alle passenden, wie bisher).</summary>
    [ObservableProperty] public partial bool NewOnlyMarked { get; set; }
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
        // Ein API-Schlüssel hat keinen Benutzer; das Feld trägt die Plattform, an die er gehen darf.
        var user = kind switch { CredentialKind.SnmpCommunity => "", CredentialKind.ApiKey => NewKeyPlatform.Id, _ => NewUserName.Trim() };
        var name = NewProfileName.Trim();
        if (name.Length == 0) name = kind switch { CredentialKind.SnmpCommunity => "SNMP-Community", CredentialKind.ApiKey => $"{NewKeyPlatform.Family} (API-Schlüssel)", _ => user };
        // Tokens gibt es nur bei Proxmox, SNMP nur an Netzwerkgeräten: Der Zweck steht damit fest, die Auswahl gilt nicht.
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
        if (skipped.Count > 0) Error = "Profil hinzugefügt, aber " + NotForText(skipped);
        // Zweck bewusst stehen lassen: Wer mehrere BMC-Konten einträgt, soll keines versehentlich auf „Alle“ stehen haben.
        return true;
    }

    /// <summary>Nach dem Hinzufügen; „Nur markierte“ gilt für dieses eine Profil, das nächste soll nicht unbemerkt eingeschränkt sein.</summary>
    private void ResetCredentialForm()
    {
        NewProfileName = "";
        NewUserName = "";
        NewKeyFile = "";
        NewOnlyMarked = false;
    }

    private static string NotForText(IEnumerable<string> skipped) => $"gilt nicht für {string.Join(", ", skipped)}: Art oder Zweck passen dort nicht.";

    /// <summary>Datei- und Pfadprobleme (Stick abgezogen, kein Zugriff, Netzwerkpfad): als Hinweis zeigen statt abzubrechen.</summary>
    private static bool IsFileProblem(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException;

    /// <summary>Angaben eines neuen Zugangsprofils ohne Geheimnis (aus dem Formular oder aus dem Tresor).</summary>
    private sealed record CredentialSpec(string Name, CredentialKind Kind, string User, CredentialPurpose Purpose, string? KeyFile,
        SnmpAuthProtocol SnmpAuth, SnmpPrivProtocol SnmpPriv)
    {
        public SavedCredential ToSaved() => new(Name, Kind, User, Purpose, SnmpAuth, SnmpPriv, KeyFile, null);
    }

    /// <summary>
    /// Prüft ein neues Profil (Pflichtfelder, Katalog, markierte Geräte) und baut es mit eigenen, schreibgeschützten Kopien der
    /// Geheimnisse; die übergebenen gibt der Aufrufer frei. Eine Stelle für Formular und Tresor. Liefert den Fehlertext oder null.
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
                return "Keine Geräte markiert. Bitte in der Liste die Geräte markieren (Klick, mit Strg oder Umschalt mehrere), für die das Profil gelten soll.";
            restrictTo = marked.Select(t => t.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        var saved = spec.ToSaved();
        var candidate = CredentialFactory.Candidate(saved, password, restrictTo);
        var problem = CredentialFactory.SecretProblem(kind, name, user, password, privacy, Credentials.Select(c => c.Profile).ToList())
                      ?? CollectorCatalog.ProfileProblem(candidate);
        // Nur für markierte Geräte, aber an keinem davon verwendbar (Art oder Zweck passt nicht): lieber gleich sagen, was dort fehlt.
        if (problem is null && restrictTo is not null)
        {
            // Nur die markierten Geräte, an denen es auch verwendet würde: „gilt für“ soll keine Geräte nennen, an die es nie geht.
            var fitting = marked.Where(m => UsesProfile(Effective(m), candidate)).ToList();
            if (fitting.Count == 0)
                problem = "Das Profil passt zu keinem der markierten Geräte (Art oder Zweck). Dort nötig: "
                          + string.Join("; ", marked.Select(m => m.Needs).Distinct()) + ".";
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

    // ---------- 3. Geräte: Liste ----------

    public ObservableCollection<TargetItem> Targets { get; } = [];
    [ObservableProperty] public partial string AddTargetText { get; set; } = "";

    /// <summary>Kennzahlen über der Liste.</summary>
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
        // Einträge unter „Erweitert“ (Adresse=Plattform) stehen auch ohne Suchtreffer in der Liste.
        foreach (var entry in _project!.NetworkDevices)
            AddOrUpdateTarget(new Target { Address = entry.Address.Trim() }, manual: true);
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
            // Treffer kommen sofort in die Liste; Meldungen eines inzwischen geschlossenen Laufs werden verworfen.
            var generation = _generation;
            var live = _targetProgressFactory(t =>
            {
                if (generation == _generation) AddOrUpdateTarget(t, manual: false);
            });
            var found = await Task.Run(() => run.DiscoverAsync(ct, live), ct);
            // Noch einmal alle: Eine Meldung kann noch unterwegs sein; vorhandene Zeilen werden nur aktualisiert.
            foreach (var t in found) AddOrUpdateTarget(t, manual: false);
            if (found.Count == 0) Error = "In den Bereichen wurde kein System gefunden.";
        }
        catch (OperationCanceledException)
        {
            Error = "Suche abgebrochen. Was bis dahin gefunden wurde, steht in der Liste.";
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
            AddOrUpdateTarget(t, manual: true);
        // Auch unter „Systeme von Hand“: So kommen sie beim Laufstart ins Kundenprofil, und ein weiterer Lauf in dieser Sitzung
        // hat sie wieder (sonst überschriebe dessen Profil die Liste ohne sie).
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
    /// Neue Zeile (nach Adresse einsortiert) oder, wenn die Suche ein schon gelistetes Gerät meldet, dessen Daten aktualisieren:
    /// Auswahl, Plattform und Markierung des Technikers bleiben. Von Hand eingetragene Geräte sind ausgewählt.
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

    /// <summary>Alle Zeilen neu bewerten (Profil hinzugefügt oder entfernt).</summary>
    private void RefreshAccess()
    {
        foreach (var t in Targets) UpdateAccess(t);
        UpdateCounts();
    }

    /// <summary>
    /// Ob und womit das Gerät gelesen wird, mit Plattform aus Liste und Auswahl wie im Lauf. Nicht nur „irgendein Collector
    /// passt“: SNMP passt auf jedes nicht erkannte System, ohne SNMP-Profil würde dort aber nichts gelesen. Nicht angefasste
    /// Zeilen folgen der Bewertung; was der Techniker selbst an- oder abgewählt hat, bleibt.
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

    /// <summary>Das Ziel, wie es der Lauf sieht: mit Plattform aus der Liste unter „Erweitert“ bzw. der Auswahl in der Zeile.</summary>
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

    /// <summary>Für den Lauf: Liste unter „Erweitert“ plus die in den Zeilen gewählten Plattformen.</summary>
    private List<NetworkDeviceEntry> EffectiveDevices() =>
        [.. _project?.NetworkDevices ?? [], .. Targets.Where(t => t.PlatformEditable && t.Platform.Id is not null).Select(t => new NetworkDeviceEntry(t.Address, t.Platform.Id!))];

    private string? ListedPlatform(string address) =>
        _project?.NetworkDevices.FirstOrDefault(e => DeviceList.SameAddress(e.Address, address))?.Platform;

    private static bool UsesProfile(Target target, CredentialProfile profile) =>
        CollectorCatalog.Plan([target], [profile]).Any(j => j.Credentials.Contains(profile));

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
        // Erst nach dem Abbruch-Token: Auch während des Speicherns lässt sich der Lauf abbrechen (dann startet er gar nicht).
        ProfileSaveNote = "";
        try
        {
            // Nur, was der Techniker selbst abgewählt hat: Geräte, die bloß mangels Zugang nicht angehakt sind, blieben sonst
            // auch mit späteren Zugangsdaten dauerhaft abgewählt.
            await SaveProfileAsync(run, Targets.Where(t => t.Touched && !t.Selected).Select(t => t.Target.Address).ToArray());
        }
        catch (Exception ex)
        {
            // Das Profil ist eine Hilfe für später: Ein unerwarteter Fehler darf den Lauf nicht verhindern.
            ProfileSaveNote = $"Kundenprofil nicht gespeichert ({ex.GetType().Name}): {ex.Message}";
        }
        try
        {
            await SaveVaultAsync();
        }
        catch (Exception ex)
        {
            // Wie beim Profil: Der Tresor darf den Lauf nicht verhindern.
            VaultSaveNote = $"Tresor nicht gespeichert ({ex.GetType().Name}): {ex.Message}";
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
                Summary = Summarize(outputs, cancelled, problem) + (Report.RedactionNote is { } note ? " " + note : "");
                Fixes = outputs is null ? [] : AccessCatalog.Fixes(outputs);
            }
            catch (Exception ex)
            {
                Summary = (problem is null ? "" : problem + " ") + "Das Dokument konnte nicht geschrieben werden: " + ex.Message;
            }
            RunDirectory = run.Directory;
            await LoadEarlierRunsAsync();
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
    [NotifyCanExecuteChangedFor(nameof(OpenWordCommand), nameof(OpenHtmlCommand), nameof(OpenExcelCommand), nameof(CreateExcelCommand))]
    public partial ReportFiles? Report { get; set; }

    /// <summary>Excel-Datei wird gerade geschrieben (sperrt Vergleich und neuen Lauf, die das Dokument ebenfalls schreiben).</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CreateExcelCommand), nameof(CompareCommand), nameof(NewRunCommand), nameof(OpenRedactionCommand))]
    public partial bool ExcelBusy { get; set; }

    [ObservableProperty] public partial string ExcelStatus { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenFolderCommand), nameof(CompareCommand), nameof(OpenRedactionCommand), nameof(CreateExcelCommand))]
    public partial string? RunDirectory { get; set; }

    [ObservableProperty] public partial string Summary { get; set; } = "";

    /// <summary>Was bei gescheiterten Abfragen hilft (dieselben Texte wie die Spalte „Behebung“ im Dokument).</summary>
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

    // Nicht neben Lauf, Vergleich oder Redaktion: Die schreiben das Dokument samt Excel-Datei selbst.
    private bool CanCreateExcel() => Report is not null && RunDirectory is not null && !ExcelBusy && !IsComparing && !IsBusy && !RedactionBusy;

    /// <summary>
    /// Nur die Excel-Datei, mit Redaktion und Firmenvorlage des vorhandenen Dokuments (Kopien im Laufordner); Word und HTML
    /// bleiben, wie sie sind (oft schon von Hand bearbeitet). Danach schreibt jedes Neuerzeugen sie mit.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanCreateExcel))]
    private async Task CreateExcelAsync()
    {
        var dir = RunDirectory!;
        ExcelBusy = true;
        ExcelStatus = "Schreibe Excel-Datei …";
        try
        {
            var path = await Task.Run(() => RunInfo.Read(dir) is { } info
                ? ReportWriter.WriteExcel(dir, info.Customer, info.Started)
                : throw new IOException("Keine lesbare run.json im Laufordner."));
            if (Report is { } report && string.Equals(dir, RunDirectory, StringComparison.OrdinalIgnoreCase)) Report = report with { Excel = path };
            ExcelStatus = "Excel-Datei erzeugt; sie wird bei jedem Neuerzeugen des Dokuments mitgeschrieben.";
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            ExcelStatus = "Excel-Datei nicht erzeugt: " + ex.Message;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Ein Programmfehler beim Aufbau der Tabelle darf die Oberfläche nicht beenden; das Dokument ist davon unberührt.
            ExcelStatus = $"Excel-Datei nicht erzeugt ({ex.GetType().Name}): {ex.Message}";
        }
        finally
        {
            ExcelBusy = false;
        }
    }

    /// <summary>
    /// Öffnet nur den eigenen Laufordner oder ein Dokument darin mit erwarteter Endung,
    /// damit später kein beliebiger Pfad (etwa aus Rohdaten) an die Shell gelangt.
    /// </summary>
    private void OpenInRun(string path, string? extension)
    {
        if (RunDirectory is null) return;
        OpenInFolder(RunDirectory, path, extension);
    }

    /// <summary>Wie <see cref="OpenInRun"/> für einen bestimmten Laufordner (Redaktion eines früheren Laufs).</summary>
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

    // ---------- Vergleich mit einem früheren Lauf ----------

    /// <summary>Frühere Läufe desselben Kunden (jüngster zuerst); leer, wenn es keine gibt.</summary>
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

    /// <summary>Den Änderungsbericht auch als Excel-Datei (Häkchen vor „Vergleichen“); eine vorhandene wird ohnehin mitgeschrieben.</summary>
    [ObservableProperty] public partial bool CompareExcel { get; set; }

    [ObservableProperty] public partial string CompareSummary { get; set; } = "";

    /// <summary>Nachbarordner lesen kann auf einem Stick oder einer Freigabe dauern: nicht im UI-Thread.</summary>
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

    /// <summary>Änderungsbericht gegen den gewählten früheren Lauf; nur Dateien, kein Netzwerk.</summary>
    [RelayCommand(CanExecute = nameof(CanCompare))]
    private async Task CompareAsync()
    {
        var old = SelectedEarlierRun!;
        var dir = RunDirectory!;
        IsComparing = true;
        CompareSummary = "Vergleiche …";
        try
        {
            var excel = CompareExcel;
            var files = await Task.Run(() => CompareWriter.Write(old.Directory, dir, excel: excel));
            Changes = files;
            // Der Vergleich schreibt das Hauptdokument samt seiner vorhandenen Excel-Datei neu; ein Hinweis dazu steht in der Zusammenfassung.
            ExcelStatus = "";
            CompareSummary =$"Verglichen mit dem Lauf vom {old.Label}: {files.Comparison.SummaryText}."
                             + (files.MainNote is { } note ? " " + note : "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                       or System.Text.Json.JsonException)
        {
            Changes = null;
            CompareSummary = "Vergleich nicht möglich: " + ex.Message;
        }
        catch (Exception ex)
        {
            // Unerwartete Fehler (z. B. ungewöhnliche Rohdaten) dürfen die Oberfläche nicht beenden; der Lauf selbst ist fertig.
            Changes = null;
            CompareSummary = $"Vergleich nicht möglich ({ex.GetType().Name}): {ex.Message}";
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

    // Während des Vergleichs nicht: Er schreibt noch in den Laufordner, und das Ergebnis gehörte sonst zum neuen Lauf.
    private bool CanStartNew() => !IsBusy && !IsComparing && !ExcelBusy;

    /// <summary>Neuer Lauf: alles zurücksetzen, Kennwörter verwerfen.</summary>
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
        // Mit den Profilen auch den Tresor: Der Schlüssel bleibt nicht länger im Speicher als nötig; für den nächsten Lauf neu öffnen.
        // Vorlagen nur aus dem Tresor gehen mit: Ohne geladenes Profil räumte sie sonst kein späterer Kundenwechsel mehr weg.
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
        // Der Herstellerbaum liest mehr als sonst: nicht still in den nächsten Lauf übernehmen.
        SnmpCapture = SnmpCaptureOption.Default;
        // sudo kann beim Kunden Sicherheits-Mails auslösen: ebenfalls nur für den Lauf, für den es gewählt wurde.
        LinuxSudo = false;
        ProfileSaveNote = "";
        VaultSaveNote = "";
        CredentialTemplateNote = "";
        Step = WizardStep.Project;
        // Der eben beendete Lauf steht jetzt in der Liste des Profils.
        _ = ReloadProfileRunsAsync();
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

/// <summary>Ein Zugangsprofil in der Liste (ohne Kennwort-Anzeige).</summary>
public sealed partial class CredentialItem(CredentialProfile profile, bool fromVault = false) : ObservableObject
{
    public CredentialProfile Profile { get; } = profile;
    /// <summary>Kam aus dem Tresor: Ohne Häkchen <see cref="SaveInVault"/> wird es beim Laufstart dort entfernt.</summary>
    public bool FromVault { get; internal set; } = fromVault;
    /// <summary>Beim Laufstart (verschlüsselt) im Tresor des Kunden speichern; Standard aus, aus dem Tresor geholte an.</summary>
    [ObservableProperty] public partial bool SaveInVault { get; set; } = fromVault;
    public string Name => Profile.Name;
    public string UserName => Profile.UserName ?? "";
    public string Scope => Profile.RestrictTo is not { } only ? "alle passenden Geräte"
        : only.Count <= 3 ? string.Join(", ", only.Order(AddressOrder))
        : $"{only.Count} Geräte: {string.Join(", ", only.Order(AddressOrder).Take(2))} …";

    private static readonly IComparer<string> AddressOrder = AddressSort.Comparer;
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

/// <summary>Plattform-Auswahl je Gerät; „automatisch“ = wie erkannt.</summary>
public sealed record PlatformOption(string? Id, string Label)
{
    public static PlatformOption Automatic { get; } = new(null, "automatisch");
    public static IReadOnlyList<PlatformOption> Options { get; } = [Automatic, .. DeviceList.Ids.Distinct(StringComparer.OrdinalIgnoreCase).Select(id => new PlatformOption(id, id))];
    public override string ToString() => Label;
}

/// <summary>Ein Gerät in der Liste.</summary>
public sealed partial class TargetItem(Target target, bool fromDiscovery, string? listedPlatform = null) : ObservableObject
{
    private bool _selected;

    public Target Target { get; private set; } = target;
    public bool FromDiscovery { get; private set; } = fromDiscovery;

    /// <summary>Wird ausgelesen (Häkchen). Eine Änderung über die Oberfläche gilt als Entscheidung des Technikers.</summary>
    public bool Selected
    {
        get => _selected;
        set
        {
            if (SetProperty(ref _selected, value)) Touched = true;
        }
    }

    /// <summary>Vom Techniker an- oder abgewählt: Die automatische Auswahl lässt die Zeile dann in Ruhe.</summary>
    public bool Touched { get; private set; }

    internal void AutoSelect(bool value) => SetProperty(ref _selected, value, nameof(Selected));

    /// <summary>Vorschlag aus dem Kundenprofil: gilt wie eine Wahl des Technikers, bis er sie ändert.</summary>
    internal void Suggest(bool value)
    {
        SetProperty(ref _selected, value, nameof(Selected));
        Touched = true;
    }

    /// <summary>Im Kundenprofil noch nicht bekannt (erstmals in der Liste).</summary>
    public bool IsNew { get; internal set; }
    /// <summary>Was das Kundenprofil an der Zeile vorgeschlagen hat („neu“, „Plattform aus Profil“, „abgewählt laut Profil“).</summary>
    public string ProfileNote { get; internal set; } = "";

    /// <summary>In der Liste markiert (für Profile „nur markierte Geräte“); setzt die Oberfläche aus der Zeilenauswahl.</summary>
    [ObservableProperty] public partial bool IsMarked { get; set; }

    /// <summary>Plattform aus der Liste unter „Erweitert“ (mit Port oder Controller-Kennung); dann ist die Auswahl gesperrt.</summary>
    public string? ListedPlatform { get; } = listedPlatform;
    public bool PlatformEditable => ListedPlatform is null;
    /// <summary>
    /// In der Zeile gewählte Plattform. Null wird zu „automatisch“: Eine Auswahl in einer wiederverwendeten Tabellenzeile kann
    /// beim Wechsel des Datenkontexts null zurückschreiben.
    /// </summary>
    public PlatformOption Platform
    {
        get => _platform;
        set => SetProperty(ref _platform, value ?? PlatformOption.Automatic);
    }

    private PlatformOption _platform = PlatformOption.Automatic;

    public string Address => Target.Address;
    /// <summary>DNS-Name, sonst NetBIOS-Name (nur Anzeige; verbunden wird über <see cref="Target.ConnectName"/>).</summary>
    public string HostName => TargetFacts.NameOf(Target) ?? "";
    public string Ports => string.Join(", ", Target.OpenPorts);
    public string Mac => TargetFacts.MacOf(Target) ?? "";
    /// <summary>Hersteller der Netzwerkkarte aus der MAC.</summary>
    public string Vendor => TargetFacts.VendorOf(Target) ?? "";
    public string Ping => TargetFacts.PingText(Target);
    /// <summary>Erkanntes Produkt (Redfish, SSH) und weitere Merkmale der Suche (TTL, NetBIOS, Zertifikat, Webserver).</summary>
    public string Details => string.Join(" · ", new[]
    {
        Target.Fingerprint("redfish.vendor") is { } v ? $"{v} {Target.Fingerprint("redfish.product")}".Trim() : Target.Fingerprint("ssh.banner"),
        TargetFacts.Summary(Target),
    }.Where(x => !string.IsNullOrEmpty(x)));

    /// <summary>Art und Gruppe nach Anwendung der Plattform.</summary>
    public string Kind { get; private set; } = KindLabel(target.Kind);
    public string Group { get; private set; } = GroupLabel(target.Kind);
    /// <summary>Reihenfolge der Gruppen: Server zuerst, nicht erkannte zuletzt.</summary>
    public int GroupOrder { get; private set; } = GroupRank(target.Kind);
    /// <summary>Sortierschlüssel innerhalb der Gruppe (IPv4 numerisch, dann IPv6, dann Namen), siehe <see cref="AddressSort"/>.</summary>
    public string OrderKey { get; } = AddressSort.SortKey(target.Address);
    /// <summary>Wird mit den eingetragenen Profilen ausgelesen (sonst nur aufgelistet).</summary>
    public bool Supported { get; private set; }
    /// <summary>Womit gelesen wird (Profilnamen) oder „fehlt“.</summary>
    public string Access { get; private set; } = "";
    /// <summary>Was das Gerät braucht (AccessNeeds).</summary>
    public string Needs { get; private set; } = "";
    /// <summary>Wie das nötige Konto eingerichtet wird (Datenblatt); nur bei Geräten ohne Zugang, sonst leer.</summary>
    public string Setup { get; private set; } = "";

    /// <summary>Neue Daten aus der Suche für eine schon gelistete Zeile.</summary>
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
        Access = jobs.Count == 0 ? "fehlt"
            : string.Join(", ", jobs.Select(j => j.Credentials.FirstOrDefault()?.Name ?? "angemeldetes Konto").Distinct());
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

    /// <summary>Gruppen der Liste.</summary>
    private static string GroupLabel(TargetKind kind) => kind switch
    {
        TargetKind.Windows => "Windows-Server",
        TargetKind.Linux => "Linux",
        TargetKind.Hypervisor => "Virtualisierung",
        TargetKind.Bmc => "Management-Boards",
        TargetKind.Storage => "Speichersysteme",
        TargetKind.NetworkDevice => "Netzwerkgeräte und Firewalls",
        TargetKind.Ups => "USV",
        _ => "Nicht erkannt",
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
