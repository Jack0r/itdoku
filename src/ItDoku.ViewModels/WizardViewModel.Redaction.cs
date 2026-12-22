using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// "Edit document" step: hide chapters and devices, own texts, contacts and logo per customer (edits.json in the customer
/// folder). Reachable from the result and for earlier runs from the run list; "Save and regenerate" rewrites the document of
/// the chosen run. Files only, no network.
/// </summary>
public sealed partial class WizardViewModel
{
    private WizardStep _redactionReturn = WizardStep.Result;
    private RunInfo? _redactionRun;
    /// <summary>Output folder at opening: saving goes into the same customer folder, even if the field has changed in the
    /// meantime.</summary>
    private string _redactionOutput = "";
    private string? _redactionLogoName;
    private byte[]? _pendingLogo;
    private string? _companyLogoName;
    private byte[]? _pendingCompanyLogo;
    /// <summary>"Remove company logo" chosen: only then does saving delete company-logo.* in the customer folder.</summary>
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
    [ObservableProperty] public partial string LogoStatus { get; set; } = Tr("No logo.");
    [ObservableProperty] public partial string CompanyLogoStatus { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveRedactionCommand), nameof(CloseRedactionCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand),
        nameof(ChooseCompanyLogoCommand), nameof(RemoveCompanyLogoCommand),
        nameof(RecalculateFindingsCommand), nameof(AddManualFindingCommand), nameof(RemoveManualFindingCommand), nameof(CreateExcelCommand))]
    public partial bool RedactionBusy { get; set; }

    /// <summary>Run folder whose document the editing rewrites.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveRedactionCommand), nameof(OpenRedactionWordCommand), nameof(OpenRedactionHtmlCommand))]
    public partial string? RedactionRunDirectory { get; set; }

    private bool CanOpenRedaction() => RunDirectory is not null && !IsBusy && !IsComparing && !ExcelBusy;

    /// <summary>From the result: edit the document of this run.</summary>
    [RelayCommand(CanExecute = nameof(CanOpenRedaction))]
    private Task OpenRedactionAsync() => LoadRedactionAsync(RunDirectory!, OutputDirectory.Trim(), WizardStep.Result);

    private static bool CanRedactRun(ProfileRunItem? item) => item is { Found: true, Remote: false };

    /// <summary>From the run list of the customer profile: edit an earlier run.</summary>
    [RelayCommand(CanExecute = nameof(CanRedactRun))]
    private async Task RedactRunAsync(ProfileRunItem? item)
    {
        // Like "Open": the folder may have changed since it was displayed; only exactly this run of this customer.
        if (item is null || _profileKey is not { } key || !LocalPaths.IsLocal(item.FullPath)
            || !await Task.Run(() => RunLocator.Matches(item.FullPath, key.Customer, item.Entry))) return;
        var customerDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(RunStore.CustomerDirectory(key.Output, key.Customer)));
        // Outside the customer folder (archive, entered by hand) "Save" writes files there: only after confirmation.
        if (!item.FullPath.StartsWith(customerDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            && !_shell.Confirm(Tr($"This run folder is outside the customer folder. Regenerate the document there with the document "
                                  + $"edits?\n\n{item.FullPath}")))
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
        // As with the customer profile: a network folder would be a logon without target range check.
        if (output.Length == 0 || !LocalPaths.IsLocal(output))
        {
            Error = Tr("Editing not possible: the output folder is missing or on the network.");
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
            RedactionRunLabel = Tr($"{loaded.Run.Customer}, run of {loaded.Run.Started.ToLocalTime().ToString(Texts.DateTimeFormat, Texts.Culture)}");
            _redactionOutputs = loaded.Outputs;
            _redactionTargets = loaded.Targets;
            Fill(loaded);
            RedactionStatus = "";
            Step = WizardStep.Redaction;
        }
        catch (Exception ex)
        {
            // Report unexpected errors during setup too instead of letting them vanish in the command.
            Error = Tr($"Editing not possible: {ex.Message}");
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

    /// <summary>Reads raw data and document edits (not on the UI thread): chapters and devices as this run contains
    /// them.</summary>
    private static RedactionChoices ReadRedactionChoices(string outputRoot, string runDirectory)
    {
        var run = RunInfo.Read(runDirectory) ?? throw new IOException(Tr($"{runDirectory} contains no readable run.json."));
        var redaction = CustomerRedactions.Load(outputRoot, run.Customer) ?? new CustomerRedaction { Customer = run.Customer };
        var outputs = RunStore.ReadRaw(runDirectory);
        var targets = RunStore.ReadTargets(runDirectory);
        // Only for the hints of the customer card: an unreadable company template does not block editing.
        CompanyTemplate? global = null;
        string? globalProblem = null;
        try
        {
            global = CompanyTemplates.LoadFrom(outputRoot);
        }
        catch (IOException ex)
        {
            globalProblem = Tr($"Company template not readable: {ex.Message} Until it is repaired, the document uses the template "
                               + $"last used for this run; the details here only take effect after that.");
        }
        // Chapters and suggestions go into the document of this run; messages above are in the language of the user interface.
        using var language = RunInfo.UseLanguage(runDirectory);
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
        // Stored chapters that this run does not have are kept unchanged (see SaveRedaction).
        RedactionDevices.Clear();
        foreach (var d in c.Devices)
            RedactionDevices.Add(new RedactionDeviceItem(d.Label, d.Addresses, d.Facts, inRun: true, d.EnvironmentOnly, d.Deselected) { Hidden = d.Hidden });
        foreach (var e in c.Unmatched)
            RedactionDevices.Add(new RedactionDeviceItem(e.Label, string.Join(", ", e.Addresses), e, inRun: false) { Hidden = true });
        // The UI shows one contact per side; further ones (entered by hand) are kept on saving.
        CustomerContact.Load(r.Contacts.FirstOrDefault(x => x.Side == ContactSide.Customer));
        ProviderContact.Load(r.Contacts.FirstOrDefault(x => x.Side == ContactSide.Provider));
        _redactionLogoName = r.Logo;
        LogoStatus = r.Logo is null ? Tr("No logo.") : Tr($"Logo saved ({r.Logo}).");
        RedactionCompany.Load(r.Company, c.GlobalCompany, c.GlobalCompanyProblem);
        if (!_companyHooked)
        {
            // The "No company logo" checkbox changes what the logo status has to say.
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
        LogoStatus = Tr("No logo (removed when saving).");
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void ChooseCompanyLogo()
    {
        if (_shell.PickImageFile() is not { } path) return;
        var (bytes, message) = LogoFile.Read(path);
        CompanyLogoStatus = message;
        if (bytes is not null) (_pendingCompanyLogo, _removeCompanyLogo) = (bytes, false);
        if (bytes is not null && RedactionCompany.NoLogo) CompanyLogoStatus += Tr(" As long as \"No company logo\" is checked, it does not "
                                                                         + "appear.");
    }

    [RelayCommand(CanExecute = nameof(CanLeaveRedaction))]
    private void RemoveCompanyLogo()
    {
        _pendingCompanyLogo = null;
        _removeCompanyLogo = _companyLogoName is not null;
        _companyLogoName = null;
        CompanyLogoStatus = CompanyLogoText() + (_removeCompanyLogo ? Tr(" The previous one is removed when saving.") : "");
    }

    /// <summary>State of the company logo for this customer; one place for load, remove, checkbox and save.</summary>
    private string CompanyLogoText() =>
        RedactionCompany.NoLogo ? Tr($"No company logo for this customer (checkbox).{(_companyLogoName is { } kept ? Tr($" Their own ({kept}) remains stored.") : "")}")
        : _companyLogoName is { } name ? Tr($"Own company logo saved ({name}).")
        : RedactionCompany.GlobalUnknown ? Tr("No own company logo: the one from the company template applies (currently not "
                                              + "readable).")
        : RedactionCompany.GlobalHasLogo ? Tr("No own company logo: the one from the company template applies.")
        : Tr("No own company logo; the company template has none either.");

    private bool CanSaveRedaction() => RedactionRunDirectory is not null && !RedactionBusy;

    /// <summary>Saves the customer's document edits and rewrites the document of the chosen run.</summary>
    [RelayCommand(CanExecute = nameof(CanSaveRedaction))]
    private async Task SaveRedactionAsync()
    {
        var run = _redactionRun!;
        var dir = RedactionRunDirectory!;
        var output = _redactionOutput;
        // Check the input first, then ask about overwriting: otherwise one confirms and still gets "not saved".
        var (thresholds, thresholdProblem) = ReadThresholds();
        if (thresholds is null)
        {
            RedactionStatus = Tr($"Not saved: {thresholdProblem}");
            return;
        }
        var chapters = RedactionChapters.Select(c => c.ToSaved()).ToList();
        var hidden = RedactionDevices.Where(d => d.Hidden).Select(d => d.Facts).ToList();
        var shownContacts = new[] { CustomerContact.ToSaved(), ProviderContact.ToSaved() }.OfType<RedactionContact>().ToList();
        var introduction = RedactionIntroduction;
        var (shownFindings, findingChoices) = FindingChoices();
        var manual = ManualFindings.Select(m => m.ToSaved()).OfType<ManualFinding>().ToList();
        var company = RedactionCompany.ToOverride();
        // Also check the limits of all input before the confirmation (the file checks them again on saving).
        var typed = new CustomerRedaction
        {
            Introduction = introduction, Chapters = chapters, HiddenDevices = hidden, Contacts = shownContacts,
            Findings = findingChoices, ManualFindings = manual, Company = company,
        };
        if (typed.LimitProblems() is { Count: > 0 } tooLong)
        {
            RedactionStatus = Tr($"Not saved: {string.Join(" ", tooLong)}");
            return;
        }
        // Edited by hand in Word: regenerating overwrites that, so only after explicit confirmation.
        if (ReportWriter.MainDocumentEdited(dir, run.Customer, run.Started)
            && !_shell.Confirm(Tr("The Word document of this run was edited after it was generated. Regenerating overwrites these "
                                  + "changes. Continue?")))
        {
            RedactionStatus = Tr("Not regenerated: the edited Word document remains unchanged. The document edits are not saved.");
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
        RedactionStatus = Tr("Saving and regenerating the document …");
        (string? Logo, string? Company, string? CompanyImported) logoProblem = default;
        try
        {
            // First the document edits (they check for a foreign customer, newer version, link), then the logo: if they
            // refuse, the previous logo also stays untouched. A new logo is only entered once it has been accepted.
            logoProblem = await Task.Run(() =>
            {
                CustomerRedactions.Update(output, run.Customer, r =>
                {
                    var shown = chapters.Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    // Chapters that this run does not have keep their settings for later runs.
                    r.Chapters = [.. r.Chapters.Where(c => !shown.Contains(c.Id)), .. chapters];
                    r.HiddenDevices = hidden;
                    r.Contacts = [.. shownContacts, .. HiddenContacts(r.Contacts)];
                    r.Introduction = string.IsNullOrWhiteSpace(introduction) ? null : introduction.Trim();
                    if (pending is null) r.Logo = logoName;
                    r.Findings = mergedFindings = MergeFindings(r.Findings, shownFindings, findingChoices);
                    r.ManualFindings = manual;
                    r.Thresholds = thresholds;
                    // State of the UI; a new logo is only entered after the import.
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
                    // A custom company logo lies as company-logo.png/.jpg in the customer folder; enter it only once it has
                    // been accepted. Delete the other format only once the new name is entered; deletion happens only after
                    // "remove".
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
                    // Entered, only the cleanup failed: the new logo applies, the message says so.
                    companyError = ex.Message;
                }
                return (logoError, companyError, imported);
            });
        }
        catch (Exception ex)
        {
            RedactionStatus = Tr($"Not saved: {ex.Message}");
            RedactionBusy = false;
            return;
        }
        FindingsSaved(mergedFindings);
        // Recalculate the list with the stored thresholds and devices: it should show what the document now uses.
        var savedForSuggestions = new CustomerRedaction { HiddenDevices = hidden, Thresholds = thresholds };
        var (runOutputs, runTargets) = (_redactionOutputs, _redactionTargets);
        try
        {
            ShowSuggestions(await SuggestInRunLanguage(savedForSuggestions, runTargets, runOutputs), keepFromList: true);
        }
        catch (Exception ex)
        {
            FindingsStatus = Tr($"Suggestions not recalculated: {ex.Message}");
        }
        // Separately per logo: only the one not accepted stays pending.
        if (logoProblem.Logo is null)
        {
            _pendingLogo = null;
            if (pending is not null) _redactionLogoName = CustomerRedactions.LogoName(pending);
            LogoStatus = _redactionLogoName is null ? Tr("No logo.") : Tr($"Logo saved ({_redactionLogoName}).");
        }
        else
        {
            LogoStatus = Tr($"Logo not applied: {logoProblem.Logo}");
        }
        // Once entered, the new company logo applies, even if only deleting the old file failed afterwards.
        var companyDone = logoProblem.Company is null || logoProblem.CompanyImported is not null;
        if (companyDone)
        {
            (_pendingCompanyLogo, _removeCompanyLogo) = (null, false);
            if (logoProblem.CompanyImported is { } imported) _companyLogoName = imported;
            CompanyLogoStatus = CompanyLogoText();
        }
        var companyNote = logoProblem.Company is not { } companyError ? ""
            : companyDone ? Tr($"Old company logo file not deleted: {companyError}")
            : Tr($"Company logo not applied: {companyError}");
        if (companyNote.Length > 0) CompanyLogoStatus = companyNote;
        var logoPrefix = (logoProblem.Logo is null ? "" : Tr($"Logo not applied ({logoProblem.Logo}). "))
                         + (companyNote.Length == 0 ? "" : companyNote + ". ");
        try
        {
            var files = await Task.Run(() => ReportWriter.WriteWithCustomerRedaction(dir, run.Customer, run.Started, writeDrawIo: false,
                customerDirectory: RunStore.CustomerDirectory(output, run.Customer)));
            if (string.Equals(dir, RunDirectory, StringComparison.OrdinalIgnoreCase))
            {
                Report = files;
                // The old Excel status ("created" or an error) no longer applies after rewriting.
                ExcelStatus = "";
            }
            RedactionStatus = Tr($"{logoPrefix}Saved; the document has been regenerated.{(hidden.Count > 0 && files.DrawIo is not null ? Tr(" The draw.io map remains unchanged (it is often edited by hand) and may show hidden devices.") : "")}{(files.RedactionNote is { } note ? " " + note : "")}");
        }
        catch (Exception ex)
        {
            // The document edits are saved; only the document is missing (usually open in Word).
            RedactionStatus = Tr($"{logoPrefix}Document edits saved, but the document was not regenerated: {ex.Message}");
        }
        finally
        {
            RedactionBusy = false;
        }
    }

    /// <summary>Contacts the UI does not show (from the second one per side).</summary>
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

/// <summary>A device of the run or a stored entry that this run does not contain (stays hidden until deselected).</summary>
public sealed partial class RedactionDeviceItem(string label, string addresses, HiddenDevice facts, bool inRun, bool environmentOnly = false, bool deselected = false) : ObservableObject
{
    public string Label { get; } = label;
    public string Addresses { get; } = addresses;
    public HiddenDevice Facts { get; } = facts;
    public bool InRun { get; } = inRun;
    /// <summary>Only environment queries (vCenter, Proxmox, AD …): they stay in the document when hiding.</summary>
    public bool EnvironmentOnly { get; } = environmentOnly;
    /// <summary>Deselected in the run: appears in the document only in the list "Found but not queried".</summary>
    public bool Deselected { get; } = deselected;
    public string Note => string.Join("; ", new[]
    {
        InRun ? null : Tr("not in this run"),
        DocumentRedaction.AddressOnly(Facts) ? Tr("identifiable only by its address") : null,
        EnvironmentOnly ? Tr("only queries for the whole environment, they remain in the document") : null,
        Deselected ? Tr("deselected, only in the list \"Found but not queried\"") : null,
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

    /// <summary>null without a name: a contact without a name is not in the document.</summary>
    public RedactionContact? ToSaved() => string.IsNullOrWhiteSpace(Name) ? null : new RedactionContact
    {
        Side = Side, Name = Name.Trim(),
        Role = string.IsNullOrWhiteSpace(Role) ? null : Role.Trim(),
        Phone = string.IsNullOrWhiteSpace(Phone) ? null : Phone.Trim(),
        Email = string.IsNullOrWhiteSpace(Email) ? null : Email.Trim(),
    };
}
