using System.Collections.ObjectModel;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Engine;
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

    /// <summary>Art des neuen Profils: Benutzer und Kennwort oder Proxmox-API-Token.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewIsToken), nameof(NewIsPassword), nameof(NewUserLabel), nameof(NewSecretLabel))]
    public partial KindOption NewKind { get; set; } = KindOption.Options[0];

    public bool NewIsToken => NewKind.Value == CredentialKind.ApiToken;
    public bool NewIsPassword => !NewIsToken;
    public string NewUserLabel => NewIsToken ? "Token-ID (benutzer@realm!name)" : "Benutzer (DOMÄNE\\name)";
    public string NewSecretLabel => NewIsToken ? "Secret (UUID)" : "Kennwort";

    /// <summary>
    /// Fügt ein Profil hinzu. Kennwort bzw. Token-Secret übernimmt die Oberfläche direkt aus der PasswordBox;
    /// das Profil behält eine eigene, schreibgeschützte Kopie. Die übergebene Kopie gibt der Aufrufer frei.
    /// </summary>
    public bool AddCredential(SecureString password)
    {
        Error = null;
        var token = NewIsToken;
        var kind = token ? CredentialKind.ApiToken : CredentialKind.UserPassword;
        // Tokens gibt es nur bei Proxmox: Der Zweck steht damit fest, die Auswahl gilt nicht.
        var purpose = token ? CredentialPurpose.Virtualization : NewPurpose?.Value ?? CredentialPurpose.All;
        var name = NewProfileName.Trim();
        var user = NewUserName.Trim();
        if (name.Length == 0) name = user;
        string? problem = user.Length == 0 ? token ? $"Token-ID fehlt (z. B. {ProxmoxTokens.Example})." : "Benutzername fehlt (z. B. FIRMA\\admin oder admin@firma.local)."
            : password.Length == 0 ? token ? "Secret fehlt." : "Kennwort fehlt."
            : token && !ProxmoxTokens.IsValidSecret(password) ? ProxmoxTokens.SecretProblem
            : Credentials.Any(c => string.Equals(c.Profile.Name, name, StringComparison.OrdinalIgnoreCase)) ? $"Ein Profil '{name}' gibt es schon."
            : token && ProxmoxTokens.DuplicateProblem(Credentials.Where(c => c.Profile.Kind == CredentialKind.ApiToken).Select(c => c.Profile.UserName), user) is { } duplicate ? duplicate
            : CollectorCatalog.ProfileProblem(new CredentialProfile { Name = name, Kind = kind, UserName = user, Purpose = purpose });
        if (problem is not null)
        {
            Error = problem;
            return false;
        }
        var secret = password.Copy();
        secret.MakeReadOnly();
        Credentials.Add(new CredentialItem(new CredentialProfile { Name = name, Kind = kind, UserName = user, Secret = secret, Purpose = purpose }));
        NewProfileName = "";
        NewUserName = "";
        // Zweck bewusst stehen lassen: Wer mehrere BMC-Konten einträgt, soll keines versehentlich auf „Alle“ stehen haben.
        return true;
    }

    [RelayCommand]
    private void RemoveCredential(CredentialItem? item)
    {
        if (item is null || !Credentials.Remove(item)) return;
        item.Profile.Secret?.Dispose();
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
                AddTargetIfNew(t, selected: CollectorCatalog.All.Any(c => c.AppliesTo(t)), fromDiscovery: true);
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
        Targets.Add(new TargetItem(target, fromDiscovery) { Selected = selected });
    }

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
                var profiles = Credentials.Select(c => c.Profile).ToArray();
                outputs = await Task.Run(() => run.CollectAsync(targets, profiles, ct), ct);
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
        foreach (var c in Credentials) c.Profile.Secret?.Dispose();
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
        foreach (var c in Credentials) c.Profile.Secret?.Dispose();
    }
}

/// <summary>Ein Zugangsprofil in der Liste (ohne Kennwort-Anzeige).</summary>
public sealed class CredentialItem(CredentialProfile profile)
{
    public CredentialProfile Profile { get; } = profile;
    public string Name => Profile.Name;
    public string UserName => Profile.UserName ?? "";
    public string Purpose => Profile.Kind == CredentialKind.ApiToken ? "Proxmox (API-Token)" : CredentialPurposes.Label(Profile.Purpose);
}

/// <summary>Eintrag der Auswahl „Art“ im Zugangsdaten-Schritt.</summary>
public sealed record KindOption(CredentialKind Value, string Label)
{
    public static IReadOnlyList<KindOption> Options { get; } =
    [
        new(CredentialKind.UserPassword, "Benutzer und Kennwort"),
        new(CredentialKind.ApiToken, "API-Token (Proxmox)"),
    ];

    public override string ToString() => Label;
}

/// <summary>Eintrag der Zweck-Auswahl (Wert und Text an einer Stelle, siehe <see cref="CredentialPurposes"/>).</summary>
public sealed record PurposeOption(CredentialPurpose Value)
{
    public static IReadOnlyList<PurposeOption> Options { get; } = CredentialPurposes.Values.Select(p => new PurposeOption(p)).ToArray();
    public string Label => CredentialPurposes.Label(Value);
    public override string ToString() => Label;
}

/// <summary>Ein System in der Auswahl.</summary>
public sealed partial class TargetItem(Target target, bool fromDiscovery) : ObservableObject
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
    /// <summary>Wird in dieser Version ausgelesen (sonst nur aufgelistet).</summary>
    public bool Supported => CollectorCatalog.All.Any(c => c.AppliesTo(Target));
}
