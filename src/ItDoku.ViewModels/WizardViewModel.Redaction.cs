using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// Schritt „Redaktion“: Kapitel und Geräte ausblenden, eigene Texte, Ansprechpartner und Logo je Kunde (redaktion.json im
/// Kundenordner). Erreichbar aus dem Ergebnis und für frühere Läufe aus der Laufliste; „Speichern und neu erzeugen“ schreibt
/// das Dokument des gewählten Laufs neu. Nur Dateien, kein Netzwerk.
/// </summary>
public sealed partial class WizardViewModel
{
    private WizardStep _redactionReturn = WizardStep.Result;
    private RunInfo? _redactionRun;
    /// <summary>Ausgabeordner beim Öffnen: Speichern geht in denselben Kundenordner, auch wenn das Feld inzwischen geändert ist.</summary>
    private string _redactionOutput = "";
    private string? _redactionLogoName;
    private byte[]? _pendingLogo;
    private string? _companyLogoName;
    private byte[]? _pendingCompanyLogo;
    /// <summary>„Firmenlogo entfernen“ gewählt: Nur dann löscht Speichern firmenlogo.* im Kundenordner.</summary>
    private bool _removeCompanyLogo;
    private bool _companyHooked;

    public ObservableCollection<RedactionChapterItem> RedactionChapters { get; } = [];
    public ObservableCollection<RedactionDeviceItem> RedactionDevices { get; } = [];
    public RedactionContactItem CustomerContact { get; } = new(ContactSide.Customer);
    public RedactionContactItem ProviderContact { get; } = new(ContactSide.Provider);
    public CustomerCompanyItem RedactionCompany { get; } = new();

    [ObservableProperty] public partial string RedactionIntroduction { get; set; } = "";
    [ObservableProperty] public partial string RedactionStatus { get; set; } = "";
    [ObservableProperty] public partial string RedactionRunLabel { get; set; } = "";
    [ObservableProperty] public partial string LogoStatus { get; set; } = "Kein Logo.";
    [ObservableProperty] public partial string CompanyLogoStatus { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveRedactionCommand), nameof(CloseRedactionCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand),
        nameof(ChooseCompanyLogoCommand), nameof(RemoveCompanyLogoCommand),
        nameof(RecalculateFindingsCommand), nameof(AddManualFindingCommand), nameof(RemoveManualFindingCommand), nameof(CreateExcelCommand))]
    public partial bool RedactionBusy { get; set; }

    /// <summary>Laufordner, dessen Dokument die Redaktion neu schreibt.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveRedactionCommand), nameof(OpenRedactionWordCommand), nameof(OpenRedactionHtmlCommand))]
    public partial string? RedactionRunDirectory { get; set; }

    private bool CanOpenRedaction() => RunDirectory is not null && !IsBusy && !IsComparing && !ExcelBusy;

    /// <summary>Aus dem Ergebnis: das Dokument dieses Laufs redigieren.</summary>
    [RelayCommand(CanExecute = nameof(CanOpenRedaction))]
    private Task OpenRedactionAsync() => LoadRedactionAsync(RunDirectory!, OutputDirectory.Trim(), WizardStep.Result);

    private static bool CanRedactRun(ProfileRunItem? item) => item is { Found: true, Remote: false };

    /// <summary>Aus der Laufliste des Kundenprofils: einen früheren Lauf redigieren.</summary>
    [RelayCommand(CanExecute = nameof(CanRedactRun))]
    private async Task RedactRunAsync(ProfileRunItem? item)
    {
        // Wie „Öffnen“: Seit dem Anzeigen kann der Ordner gewechselt haben; nur genau dieser Lauf dieses Kunden.
        if (item is null || _profileKey is not { } key || !LocalPaths.IsLocal(item.FullPath)
            || !await Task.Run(() => RunLocator.Matches(item.FullPath, key.Customer, item.Entry))) return;
        var customerDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(RunStore.CustomerDirectory(key.Output, key.Customer)));
        // Außerhalb des Kundenordners (Archiv, von Hand eingetragen) schreibt „Speichern“ dort Dateien: erst nach Rückfrage.
        if (!item.FullPath.StartsWith(customerDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            && !_shell.Confirm($"Dieser Laufordner liegt außerhalb des Kundenordners. Dort das Dokument mit der Redaktion neu erzeugen?\n\n{item.FullPath}"))
            return;
        await LoadRedactionAsync(item.FullPath, key.Output, WizardStep.Project);
    }

    private bool CanLeaveRedaction() => !RedactionBusy;

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void CloseRedaction()
    {
        _pendingLogo = null;
        (_pendingCompanyLogo, _removeCompanyLogo) = (null, false);
        Step = _redactionReturn;
    }

    private async Task LoadRedactionAsync(string runDirectory, string output, WizardStep returnTo)
    {
        Error = null;
        // Wie beim Kundenprofil: Ein Netzwerkordner wäre eine Anmeldung ohne Zielbereich-Prüfung.
        if (output.Length == 0 || !LocalPaths.IsLocal(output))
        {
            Error = "Redaktion nicht möglich: Der Ausgabeordner fehlt oder liegt im Netzwerk.";
            return;
        }
        RedactionBusy = true;
        try
        {
            var loaded = await Task.Run(() => ReadRedactionChoices(output, runDirectory));
            _redactionOutput = output;
            _redactionRun = loaded.Run;
            _redactionReturn = returnTo;
            RedactionStandalone = returnTo != WizardStep.Result;
            _pendingLogo = null;
            (_pendingCompanyLogo, _removeCompanyLogo) = (null, false);
            RedactionRunDirectory = runDirectory;
            RedactionRunLabel = $"{loaded.Run.Customer}, Lauf vom {loaded.Run.Started.ToLocalTime():dd.MM.yyyy HH:mm}";
            _redactionOutputs = loaded.Outputs;
            _redactionTargets = loaded.Targets;
            Fill(loaded);
            RedactionStatus = "";
            Step = WizardStep.Redaction;
        }
        catch (Exception ex)
        {
            // Auch unerwartete Fehler beim Aufbau melden statt im Befehl zu verschwinden.
            Error = "Redaktion nicht möglich: " + ex.Message;
        }
        finally
        {
            RedactionBusy = false;
        }
    }

    private sealed record RedactionChoices(RunInfo Run, CustomerRedaction Redaction, IReadOnlyList<ChapterChoice> Chapters,
        IReadOnlyList<DeviceChoice> Devices, IReadOnlyList<HiddenDevice> Unmatched,
        IReadOnlyList<CollectorOutput> Outputs, IReadOnlyList<Target> Targets, IReadOnlyList<FindingSuggestion> Suggestions,
        CompanyTemplate? GlobalCompany, string? GlobalCompanyProblem);

    /// <summary>Liest Rohdaten und Redaktion (nicht im UI-Thread): Kapitel und Geräte so, wie sie dieser Lauf enthält.</summary>
    private static RedactionChoices ReadRedactionChoices(string outputRoot, string runDirectory)
    {
        var run = RunInfo.Read(runDirectory) ?? throw new IOException($"{runDirectory} enthält keine lesbare run.json.");
        var redaction = CustomerRedactions.Load(outputRoot, run.Customer) ?? new CustomerRedaction { Customer = run.Customer };
        var outputs = RunStore.ReadRaw(runDirectory);
        var targets = RunStore.ReadTargets(runDirectory);
        // Nur für die Hinweise der Kundenkarte: Eine unlesbare Firmenvorlage sperrt die Redaktion nicht.
        CompanyTemplate? global = null;
        string? globalProblem = null;
        try
        {
            global = CompanyTemplates.LoadFrom(outputRoot);
        }
        catch (IOException ex)
        {
            globalProblem = "Firmenvorlage nicht lesbar: " + ex.Message
                            + " Bis sie repariert ist, nimmt das Dokument die zuletzt verwendete Vorlage dieses Laufs; die Angaben hier wirken erst danach.";
        }
        var plain = DocumentBuilder.Build(run.Customer, outputs, run.Started, targets, ItDoku.Report.Compare.CompareWriter.ReadIndex(runDirectory));
        return new RedactionChoices(run, redaction, DocumentRedaction.ChapterChoices(plain),
            DocumentRedaction.DeviceChoices(redaction, targets, outputs), DocumentRedaction.Unmatched(redaction, targets, outputs),
            outputs, targets, DocumentRedaction.SuggestFindings(redaction, targets, outputs), global, globalProblem);
    }

    private void Fill(RedactionChoices c)
    {
        var r = c.Redaction;
        RedactionIntroduction = r.Introduction ?? "";
        RedactionChapters.Clear();
        foreach (var ch in c.Chapters)
        {
            var saved = r.Chapter(ch.Id);
            var item = new RedactionChapterItem(ch.Id, ch.Title)
            {
                Hidden = saved?.Hidden ?? false, Introduction = saved?.Introduction ?? "", Assessment = saved?.Assessment ?? "",
            };
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(RedactionChapterItem.Hidden)) MarkHiddenChapters();
            };
            RedactionChapters.Add(item);
        }
        // Gespeicherte Kapitel, die dieser Lauf nicht hat, bleiben unverändert erhalten (siehe SaveRedaction).
        RedactionDevices.Clear();
        foreach (var d in c.Devices)
            RedactionDevices.Add(new RedactionDeviceItem(d.Label, d.Addresses, d.Facts, inRun: true, d.EnvironmentOnly, d.Deselected) { Hidden = d.Hidden });
        foreach (var e in c.Unmatched)
            RedactionDevices.Add(new RedactionDeviceItem(e.Label, string.Join(", ", e.Addresses), e, inRun: false) { Hidden = true });
        // Die Oberfläche zeigt je Seite einen Ansprechpartner; weitere (von Hand eingetragen) bleiben beim Speichern erhalten.
        CustomerContact.Load(r.Contacts.FirstOrDefault(x => x.Side == ContactSide.Customer));
        ProviderContact.Load(r.Contacts.FirstOrDefault(x => x.Side == ContactSide.Provider));
        _redactionLogoName = r.Logo;
        LogoStatus = r.Logo is null ? "Kein Logo." : $"Logo gespeichert ({r.Logo}).";
        RedactionCompany.Load(r.Company, c.GlobalCompany, c.GlobalCompanyProblem);
        if (!_companyHooked)
        {
            // Das Häkchen „Kein Firmenlogo“ ändert, was der Logo-Status sagen muss.
            RedactionCompany.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(CustomerCompanyItem.NoLogo)) CompanyLogoStatus = CompanyLogoText();
            };
            _companyHooked = true;
        }
        _companyLogoName = r.Company?.Logo;
        CompanyLogoStatus = CompanyLogoText();
        FillFindings(r, c.Suggestions);
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void ChooseLogo()
    {
        if (_shell.PickImageFile() is not { } path) return;
        var (bytes, message) = LogoFile.Read(path);
        LogoStatus = message;
        if (bytes is not null) _pendingLogo = bytes;
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void RemoveLogo()
    {
        _pendingLogo = null;
        _redactionLogoName = null;
        LogoStatus = "Kein Logo (wird beim Speichern entfernt).";
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void ChooseCompanyLogo()
    {
        if (_shell.PickImageFile() is not { } path) return;
        var (bytes, message) = LogoFile.Read(path);
        CompanyLogoStatus = message;
        if (bytes is not null) (_pendingCompanyLogo, _removeCompanyLogo) = (bytes, false);
        if (bytes is not null && RedactionCompany.NoLogo) CompanyLogoStatus += " Solange „Kein Firmenlogo“ angehakt ist, erscheint es nicht.";
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void RemoveCompanyLogo()
    {
        _pendingCompanyLogo = null;
        _removeCompanyLogo = _companyLogoName is not null;
        _companyLogoName = null;
        CompanyLogoStatus = CompanyLogoText() + (_removeCompanyLogo ? " Das bisherige wird beim Speichern entfernt." : "");
    }

    /// <summary>Stand des Firmenlogos für diesen Kunden; eine Stelle für Laden, Entfernen, Häkchen und Speichern.</summary>
    private string CompanyLogoText() =>
        RedactionCompany.NoLogo ? "Kein Firmenlogo für diesen Kunden (Häkchen)." + (_companyLogoName is { } kept ? $" Das eigene ({kept}) bleibt gespeichert." : "")
        : _companyLogoName is { } name ? $"Eigenes Firmenlogo gespeichert ({name})."
        : RedactionCompany.GlobalUnknown ? "Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage (derzeit nicht lesbar)."
        : RedactionCompany.GlobalHasLogo ? "Kein eigenes Firmenlogo: Es gilt das der Firmenvorlage."
        : "Kein eigenes Firmenlogo; auch die Firmenvorlage hat keins.";

    private bool CanSaveRedaction() => RedactionRunDirectory is not null && !RedactionBusy;

    /// <summary>Speichert die Redaktion des Kunden und schreibt das Dokument des gewählten Laufs neu.</summary>
    [RelayCommand(CanExecute = nameof(CanSaveRedaction))]
    private async Task SaveRedactionAsync()
    {
        var run = _redactionRun!;
        var dir = RedactionRunDirectory!;
        var output = _redactionOutput;
        // Erst die Eingaben prüfen, dann nach dem Überschreiben fragen: sonst bestätigt man und bekommt doch „nicht gespeichert“.
        var (thresholds, thresholdProblem) = ReadThresholds();
        if (thresholds is null)
        {
            RedactionStatus = "Nicht gespeichert: " + thresholdProblem;
            return;
        }
        var chapters = RedactionChapters.Select(c => c.ToSaved()).ToList();
        var hidden = RedactionDevices.Where(d => d.Hidden).Select(d => d.Facts).ToList();
        var shownContacts = new[] { CustomerContact.ToSaved(), ProviderContact.ToSaved() }.OfType<RedactionContact>().ToList();
        var introduction = RedactionIntroduction;
        var (shownFindings, findingChoices) = FindingChoices();
        var manual = ManualFindings.Select(m => m.ToSaved()).OfType<ManualFinding>().ToList();
        var company = RedactionCompany.ToOverride();
        // Auch die Grenzen aller Eingaben vor der Rückfrage prüfen (die Datei prüft sie beim Speichern noch einmal).
        var typed = new CustomerRedaction
        {
            Introduction = introduction, Chapters = chapters, HiddenDevices = hidden, Contacts = shownContacts,
            Findings = findingChoices, ManualFindings = manual, Company = company,
        };
        if (typed.LimitProblems() is { Count: > 0 } tooLong)
        {
            RedactionStatus = "Nicht gespeichert: " + string.Join(" ", tooLong);
            return;
        }
        // Von Hand in Word nachgearbeitet: Neu erzeugen überschreibt das, also nur nach ausdrücklicher Bestätigung.
        if (ReportWriter.MainDocumentEdited(dir, run.Customer, run.Started)
            && !_shell.Confirm("Das Word-Dokument dieses Laufs wurde nach dem Erzeugen bearbeitet. Neu erzeugen überschreibt diese Änderungen. Fortfahren?"))
        {
            RedactionStatus = "Nicht neu erzeugt: Das bearbeitete Word-Dokument bleibt unverändert. Die Redaktion ist nicht gespeichert.";
            return;
        }
        List<FindingChoice> mergedFindings = [];
        var pending = _pendingLogo;
        var logoName = _redactionLogoName;
        var pendingCompany = _pendingCompanyLogo;
        var companyLogoName = _companyLogoName;
        var removeCompanyLogo = _removeCompanyLogo;
        var customerDir = RunStore.CustomerDirectory(output, run.Customer);
        RedactionBusy = true;
        RedactionStatus = "Speichere und erzeuge das Dokument neu …";
        (string? Logo, string? Company, string? CompanyImported) logoProblem = default;
        try
        {
            // Erst die Redaktion (sie prüft fremden Kunden, neuere Version, Verknüpfung), dann das Logo: Lehnt sie ab, bleibt
            // auch das bisherige Logo unberührt. Ein neues Logo wird erst eingetragen, wenn es übernommen ist.
            logoProblem = await Task.Run(() =>
            {
                CustomerRedactions.Update(output, run.Customer, r =>
                {
                    var shown = chapters.Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    // Kapitel, die dieser Lauf nicht hat, behalten ihre Einstellungen für spätere Läufe.
                    r.Chapters = [.. r.Chapters.Where(c => !shown.Contains(c.Id)), .. chapters];
                    r.HiddenDevices = hidden;
                    r.Contacts = [.. shownContacts, .. HiddenContacts(r.Contacts)];
                    r.Introduction = string.IsNullOrWhiteSpace(introduction) ? null : introduction.Trim();
                    if (pending is null) r.Logo = logoName;
                    r.Findings = mergedFindings = MergeFindings(r.Findings, shownFindings, findingChoices);
                    r.ManualFindings = manual;
                    r.Thresholds = thresholds;
                    // Stand der Oberfläche; ein neues Logo wird erst nach dem Import eingetragen.
                    company.Logo = companyLogoName;
                    r.Company = company;
                });
                string? logoError = null, companyError = null, imported = null;
                if (pending is not null)
                {
                    try
                    {
                        var name = CustomerRedactions.ImportLogo(output, run.Customer, pending);
                        CustomerRedactions.Update(output, run.Customer, r => r.Logo = name);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                    {
                        logoError = ex.Message;
                    }
                }
                try
                {
                    // Ein eigenes Firmenlogo liegt als firmenlogo.png/.jpg im Kundenordner; erst eintragen, wenn es übernommen ist.
                    // Das andere Format erst löschen, wenn der neue Name eingetragen ist; gelöscht wird nur nach „entfernen“.
                    if (pendingCompany is not null)
                    {
                        var name = CompanyTemplates.ImportLogo(customerDir, pendingCompany, removeOthers: false);
                        CustomerRedactions.Update(output, run.Customer, r => (r.Company ??= new CompanyTemplate()).Logo = name);
                        imported = name;
                        CompanyTemplates.RemoveLogos(customerDir, keep: name);
                    }
                    else if (removeCompanyLogo)
                    {
                        CompanyTemplates.RemoveLogos(customerDir);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    // Eingetragen, nur das Aufräumen scheiterte: Das neue Logo gilt, die Meldung sagt es.
                    companyError = ex.Message;
                }
                return (logoError, companyError, imported);
            });
        }
        catch (Exception ex)
        {
            RedactionStatus = "Nicht gespeichert: " + ex.Message;
            RedactionBusy = false;
            return;
        }
        FindingsSaved(mergedFindings);
        // Die Liste mit den gespeicherten Schwellen und Geräten neu berechnen: Sie soll zeigen, was das Dokument jetzt nutzt.
        var savedForSuggestions = new CustomerRedaction { HiddenDevices = hidden, Thresholds = thresholds };
        var (runOutputs, runTargets) = (_redactionOutputs, _redactionTargets);
        try
        {
            ShowSuggestions(await Task.Run(() => DocumentRedaction.SuggestFindings(savedForSuggestions, runTargets, runOutputs)), keepFromList: true);
        }
        catch (Exception ex)
        {
            FindingsStatus = "Vorschläge nicht neu berechnet: " + ex.Message;
        }
        // Je Logo getrennt: Nur das nicht übernommene bleibt vorgemerkt.
        if (logoProblem.Logo is null)
        {
            _pendingLogo = null;
            if (pending is not null) _redactionLogoName = CustomerRedactions.LogoName(pending);
            LogoStatus = _redactionLogoName is null ? "Kein Logo." : $"Logo gespeichert ({_redactionLogoName}).";
        }
        else
        {
            LogoStatus = "Logo nicht übernommen: " + logoProblem.Logo;
        }
        // Eingetragen gilt das neue Firmenlogo, auch wenn danach nur das Löschen der alten Datei scheiterte.
        var companyDone = logoProblem.Company is null || logoProblem.CompanyImported is not null;
        if (companyDone)
        {
            (_pendingCompanyLogo, _removeCompanyLogo) = (null, false);
            if (logoProblem.CompanyImported is { } imported) _companyLogoName = imported;
            CompanyLogoStatus = CompanyLogoText();
        }
        var companyNote = logoProblem.Company is not { } companyError ? ""
            : companyDone ? "Alte Firmenlogo-Datei nicht gelöscht: " + companyError
            : "Firmenlogo nicht übernommen: " + companyError;
        if (companyNote.Length > 0) CompanyLogoStatus = companyNote;
        var logoPrefix = (logoProblem.Logo is null ? "" : "Logo nicht übernommen (" + logoProblem.Logo + "). ")
                         + (companyNote.Length == 0 ? "" : companyNote + ". ");
        try
        {
            var files = await Task.Run(() => ReportWriter.WriteWithCustomerRedaction(dir, run.Customer, run.Started, writeDrawIo: false,
                customerDirectory: RunStore.CustomerDirectory(output, run.Customer)));
            if (string.Equals(dir, RunDirectory, StringComparison.OrdinalIgnoreCase))
            {
                Report = files;
                // Der alte Excel-Status („erzeugt“ oder ein Fehler) gilt nach dem Neuschreiben nicht mehr.
                ExcelStatus = "";
            }
            RedactionStatus = logoPrefix + "Gespeichert; das Dokument ist neu erzeugt."
                              + (hidden.Count > 0 && files.DrawIo is not null
                                  ? " Die draw.io-Karte bleibt unverändert (sie wird oft von Hand bearbeitet) und kann ausgeblendete Geräte zeigen."
                                  : "")
                              + (files.RedactionNote is { } note ? " " + note : "");
        }
        catch (Exception ex)
        {
            // Die Redaktion ist gespeichert; nur das Dokument fehlt (meist in Word geöffnet).
            RedactionStatus = logoPrefix + "Redaktion gespeichert, das Dokument aber nicht neu erzeugt: " + ex.Message;
        }
        finally
        {
            RedactionBusy = false;
        }
    }

    /// <summary>Ansprechpartner, die die Oberfläche nicht zeigt (jeweils ab dem zweiten je Seite).</summary>
    private static IEnumerable<RedactionContact> HiddenContacts(IEnumerable<RedactionContact> saved) =>
        saved.GroupBy(c => c.Side).SelectMany(g => g.Skip(1));

    private bool HasRedactionDocument() => RedactionRunDirectory is not null && _redactionRun is not null;

    [RelayCommand(CanExecute = nameof(HasRedactionDocument))]
    private void OpenRedactionWord()
    {
        var (word, _) = ReportWriter.MainFiles(RedactionRunDirectory!, _redactionRun!.Customer, _redactionRun.Started);
        OpenInFolder(RedactionRunDirectory!, word, ".docx");
    }

    [RelayCommand(CanExecute = nameof(HasRedactionDocument))]
    private void OpenRedactionHtml()
    {
        var (_, html) = ReportWriter.MainFiles(RedactionRunDirectory!, _redactionRun!.Customer, _redactionRun.Started);
        OpenInFolder(RedactionRunDirectory!, html, ".html");
    }
}

public sealed partial class RedactionChapterItem(string id, string title) : ObservableObject
{
    public string Id { get; } = id;
    public string Title { get; } = title;
    [ObservableProperty] public partial bool Hidden { get; set; }
    [ObservableProperty] public partial string Introduction { get; set; } = "";
    [ObservableProperty] public partial string Assessment { get; set; } = "";

    public ChapterRedaction ToSaved() => new()
    {
        Id = Id, Hidden = Hidden,
        Introduction = string.IsNullOrWhiteSpace(Introduction) ? null : Introduction.Trim(),
        Assessment = string.IsNullOrWhiteSpace(Assessment) ? null : Assessment.Trim(),
    };
}

/// <summary>Ein Gerät des Laufs oder ein gespeicherter Eintrag, den dieser Lauf nicht enthält (bleibt ausgeblendet, bis abgewählt).</summary>
public sealed partial class RedactionDeviceItem(string label, string addresses, HiddenDevice facts, bool inRun, bool environmentOnly = false, bool deselected = false) : ObservableObject
{
    public string Label { get; } = label;
    public string Addresses { get; } = addresses;
    public HiddenDevice Facts { get; } = facts;
    public bool InRun { get; } = inRun;
    /// <summary>Nur Umgebungsabfragen (vCenter, Proxmox, AD …): Sie bleiben beim Ausblenden im Dokument.</summary>
    public bool EnvironmentOnly { get; } = environmentOnly;
    /// <summary>Im Lauf abgewählt: steht im Dokument nur in der Liste „Gefunden, aber nicht abgefragt“.</summary>
    public bool Deselected { get; } = deselected;
    public string Note => string.Join("; ", new[]
    {
        InRun ? null : "nicht in diesem Lauf",
        DocumentRedaction.AddressOnly(Facts) ? "nur an der Adresse erkennbar" : null,
        EnvironmentOnly ? "nur Abfragen für die ganze Umgebung, sie bleiben im Dokument" : null,
        Deselected ? "abgewählt, nur in der Liste „Gefunden, aber nicht abgefragt“" : null,
    }.OfType<string>());
    [ObservableProperty] public partial bool Hidden { get; set; }
}

public sealed partial class RedactionContactItem(ContactSide side) : ObservableObject
{
    public ContactSide Side { get; } = side;
    [ObservableProperty] public partial string Name { get; set; } = "";
    [ObservableProperty] public partial string Role { get; set; } = "";
    [ObservableProperty] public partial string Phone { get; set; } = "";
    [ObservableProperty] public partial string Email { get; set; } = "";

    public void Load(RedactionContact? c)
    {
        Name = c?.Name ?? "";
        Role = c?.Role ?? "";
        Phone = c?.Phone ?? "";
        Email = c?.Email ?? "";
    }

    /// <summary>null ohne Namen: ein Ansprechpartner ohne Namen steht nicht im Dokument.</summary>
    public RedactionContact? ToSaved() => string.IsNullOrWhiteSpace(Name) ? null : new RedactionContact
    {
        Side = Side, Name = Name.Trim(),
        Role = string.IsNullOrWhiteSpace(Role) ? null : Role.Trim(),
        Phone = string.IsNullOrWhiteSpace(Phone) ? null : Phone.Trim(),
        Email = string.IsNullOrWhiteSpace(Email) ? null : Email.Trim(),
    };
}
