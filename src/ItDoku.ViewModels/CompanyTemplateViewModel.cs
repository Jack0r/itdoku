using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// Input fields of the company template with color preview; one place for the "Company template" window (global) and the card
/// "Company details for this customer" in the Edit document step.
/// </summary>
public partial class CompanyFieldsItem : ObservableObject
{
    [ObservableProperty] public partial string Name { get; set; } = "";
    [ObservableProperty] public partial string Address { get; set; } = "";
    [ObservableProperty] public partial string Phone { get; set; } = "";
    [ObservableProperty] public partial string Email { get; set; } = "";
    [ObservableProperty] public partial string Web { get; set; } = "";
    [ObservableProperty] public partial string Confidentiality { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ColorPreview), nameof(UsedColor), nameof(ColorNote))]
    public partial string AccentColor { get; set; } = "";

    /// <summary>Entered color for the preview area; null: empty or invalid.</summary>
    public string? ColorPreview => CompanyTemplate.NormalizeColor(AccentColor);

    /// <summary>Color actually used (after the readability rule); null: no custom color.</summary>
    public string? UsedColor => AccentColors.From(AccentColor) is { Custom: true } c ? "#" + c.Title : null;

    /// <summary>Hint on the color: invalid, darkened or used unchanged.</summary>
    public string ColorNote =>
        string.IsNullOrWhiteSpace(AccentColor) ? EmptyColorNote
        : ColorPreview is null ? Tr("Enter as #RRGGBB (e.g. #1F3864).")
        : AccentColors.AdjustmentNote(AccentColor) ?? Tr("Is used as entered.");

    /// <summary>Hint for an empty color (window: default colors; customer card: color of the company template).</summary>
    protected virtual string EmptyColorNote => Tr("Without a color: the default colors.");

    public void LoadFields(CompanyTemplate? t)
    {
        Name = t?.Name ?? "";
        Address = t?.Address ?? "";
        Phone = t?.Phone ?? "";
        Email = t?.Email ?? "";
        Web = t?.Web ?? "";
        AccentColor = t?.AccentColor ?? "";
        Confidentiality = t?.Confidentiality ?? "";
    }

    /// <summary>Inputs as a template (empty fields null); the caller sets the logo.</summary>
    public CompanyTemplate ToTemplate()
    {
        static string? V(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        return new CompanyTemplate
        {
            Name = V(Name), Address = V(Address), Phone = V(Phone), Email = V(Email), Web = V(Web),
            AccentColor = V(AccentColor), Confidentiality = V(Confidentiality),
        };
    }
}

/// <summary>Read and check a chosen logo from a local drive; one place for customer logo and company logo.</summary>
public static class LogoFile
{
    /// <summary>Bytes and message; Bytes null: not accepted (reason in the message).</summary>
    public static (byte[]? Bytes, string Message) Read(string path)
    {
        // As with the output folder: reading a file on the network would be a logon without target range check.
        if (!LocalPaths.IsLocal(path)) return (null, Tr("The logo must be on this computer or the USB stick, not on the network."));
        try
        {
            if (CustomerRedactions.ReadAtMost(path, CustomerRedactions.MaxLogoBytes) is not { } bytes)
                return (null, Tr($"The logo is larger than {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB."));
            if (CustomerRedactions.LogoName(bytes) is null) return (null, Tr("The logo must be a PNG or JPEG image."));
            // Without metadata (EXIF, XMP, comments, appended data): otherwise it would be in every document at the customer.
            if (ImageMetadata.Strip(bytes) is not { } clean) return (null, Tr("The logo is not a complete PNG or JPEG image."));
            return (clean, Tr($"New logo selected ({Path.GetFileName(path)}); it is applied when saving."));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, Tr($"Logo not readable: {ex.Message}"));
        }
    }
}

/// <summary>
/// "Company template" window: company.json and company logo in the output folder. Saving writes immediately and affects all
/// future documents of this output folder. An unreadable or newer file is never overwritten (saving stays disabled).
/// </summary>
public sealed partial class CompanyTemplateViewModel : CompanyFieldsItem
{
    private readonly string _outputRoot;
    private readonly IShell _shell;
    private string? _logoName;
    private byte[]? _pendingLogo;
    private bool _removeLogo;

    [ObservableProperty] public partial string Status { get; set; } = "";
    [ObservableProperty] public partial string LogoStatus { get; set; } = Tr("No company logo.");

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand))]
    public partial bool Blocked { get; set; }

    /// <summary>Saving is in progress (files often on the USB stick): buttons disabled, the UI stays usable.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand))]
    [NotifyPropertyChangedFor(nameof(Editable))]
    public partial bool Busy { get; set; }

    /// <summary>Fields and "Cancel" only while not saving (input made afterwards would otherwise be lost silently).</summary>
    public bool Editable => !Busy;

    /// <summary>After successful saving (the window closes).</summary>
    public event EventHandler? Saved;

    public string OutputRoot => _outputRoot;

    /// <summary>Reads company.json; do not call on the UI thread (the output folder is often on the stick), see <see
    /// cref="LoadAsync"/>.</summary>
    public CompanyTemplateViewModel(string outputRoot, IShell shell)
    {
        _outputRoot = outputRoot;
        _shell = shell;
        try
        {
            var t = CompanyTemplates.LoadFrom(outputRoot);
            if (t?.Version > CompanyTemplate.CurrentVersion)
            {
                Blocked = true;
                Status = Tr($"The company template comes from a newer ITDoku version (format {t.Version}); it is not changed here.");
            }
            LoadFields(t);
            _logoName = t?.Logo;
            LogoStatus = _logoName is null ? Tr("No company logo.") : Tr($"Company logo saved ({_logoName}).");
        }
        catch (IOException ex)
        {
            Blocked = true;
            Status = Tr($"The company template could not be read and will not be overwritten: {ex.Message}");
        }
    }

    /// <summary>Prepare the window without holding up the UI thread with reading.</summary>
    public static Task<CompanyTemplateViewModel> LoadAsync(string outputRoot, IShell shell) =>
        Task.Run(() => new CompanyTemplateViewModel(outputRoot, shell));

    private bool CanSave() => !Blocked && !Busy;

    [RelayCommand(CanExecute = nameof(CanSave))]
    private void ChooseLogo()
    {
        if (_shell.PickImageFile() is not { } path) return;
        var (bytes, message) = LogoFile.Read(path);
        LogoStatus = message;
        if (bytes is null) return;
        _pendingLogo = bytes;
        _removeLogo = false;
    }

    [RelayCommand(CanExecute = nameof(CanSave))]
    private void RemoveLogo()
    {
        _pendingLogo = null;
        _removeLogo = _logoName is not null;
        LogoStatus = _logoName is null ? Tr("No company logo.") : Tr("No company logo (removed when saving).");
    }

    /// <summary>Checks, saves and raises <see cref="Saved"/>; on an error the window stays open.</summary>
    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task SaveAsync()
    {
        var input = ToTemplate();
        if (input.Problems() is { Count: > 0 } problems)
        {
            Status = Tr($"Not saved: {string.Join(" ", problems)}");
            return;
        }
        var (pending, remove, logoName, root) = (_pendingLogo, _removeLogo, _logoName, _outputRoot);
        Busy = true;
        Status = Tr("Saving …");
        try
        {
            var result = await Task.Run(() => Store(root, input, pending, remove, logoName));
            _logoName = result.LogoName;
            if (result.Error is { } error)
            {
                Status = (result.FieldsSaved ? Tr("Details saved, company logo not applied: ") : Tr("Not saved: ")) + error;
                if (result.FieldsSaved) LogoStatus = _logoName is null ? Tr("No company logo.") : Tr($"Company logo saved ({_logoName}).");
                return;
            }
            (_pendingLogo, _removeLogo) = (null, false);
            Status = Tr("Saved.");
        }
        finally
        {
            Busy = false;
        }
        Saved?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Result of saving: details saved?, error text, logo name valid afterwards.</summary>
    private sealed record StoreResult(bool FieldsSaved, string? Error, string? LogoName);

    /// <summary>Writes details and logo (not on the UI thread). The logo stays pending on an error.</summary>
    private static StoreResult Store(string root, CompanyTemplate input, byte[]? pending, bool remove, string? logoName)
    {
        try
        {
            // First the details (they check for a newer version and a link), then the logo: if the file refuses, the logo
            // stays.
            CompanyTemplates.Update(root, t =>
            {
                foreach (var f in CompanyTemplate.Fields) f.Set(t, f.Get(input));
                if (remove) t.Logo = null;
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new StoreResult(false, ex.Message, logoName);
        }
        if (remove && pending is null) logoName = null;
        try
        {
            if (pending is not null)
            {
                // Delete the other format only once the new name is entered.
                var name = CompanyTemplates.ImportLogo(root, pending, removeOthers: false);
                CompanyTemplates.Update(root, t => t.Logo = name);
                logoName = name;
                CompanyTemplates.RemoveLogos(root, keep: name);
            }
            else if (remove)
            {
                CompanyTemplates.RemoveLogos(root);
            }
            return new StoreResult(true, null, logoName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new StoreResult(true, ex.Message, logoName);
        }
    }
}

/// <summary>
/// Card "Company details for this customer" in the Edit document step: an empty field takes the value of the company template
/// (the hints show it); only the confidentiality note and the company logo can be deliberately left blank. The custom company
/// logo is managed by the wizard (it is a file in the customer folder).
/// </summary>
public sealed partial class CustomerCompanyItem : CompanyFieldsItem
{
    private CompanyTemplate? _global;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfidentialityEnabled))]
    public partial bool NoConfidentiality { get; set; }

    /// <summary>With "no note", an entered note would have no effect.</summary>
    public bool ConfidentialityEnabled => !NoConfidentiality;
    [ObservableProperty] public partial bool NoLogo { get; set; }

    /// <summary>Hint if the company template is not readable (then the document takes the template last applied to the
    /// run).</summary>
    [ObservableProperty] public partial string GlobalProblem { get; set; } = "";

    public string NameHint => GlobalHint(_global?.Name);
    public string AddressHint => GlobalHint(_global?.Address);
    public string PhoneHint => GlobalHint(_global?.Phone);
    public string EmailHint => GlobalHint(_global?.Email);
    public string WebHint => GlobalHint(_global?.Web);
    public string ConfidentialityHint => GlobalHint(_global?.Confidentiality);

    /// <summary>Company logo of the template, if this customer has none of their own.</summary>
    public bool GlobalHasLogo => _global?.Logo is not null;

    /// <summary>true: the company template is not readable, the hints can say nothing about its values.</summary>
    public bool GlobalUnknown => GlobalProblem.Length > 0;

    protected override string EmptyColorNote => GlobalUnknown ? Tr("Without a color: those of the company template.") : _global?.AccentColor is { } c ? Tr($"Without a color: those of the company template ({c}).") : Tr("Without a color: the default colors.");

    /// <summary>Stored override of the customer and the global template (null: none or not readable).</summary>
    public void Load(CompanyTemplate? own, CompanyTemplate? global, string? globalProblem)
    {
        _global = global;
        LoadFields(own);
        NoConfidentiality = own?.NoConfidentiality == true;
        NoLogo = own?.NoLogo == true;
        GlobalProblem = globalProblem ?? "";
        foreach (var name in new[] { nameof(NameHint), nameof(AddressHint), nameof(PhoneHint), nameof(EmailHint), nameof(WebHint),
                     nameof(ConfidentialityHint), nameof(GlobalHasLogo), nameof(ColorNote) })
            OnPropertyChanged(name);
    }

    /// <summary>Inputs including checkboxes as an override; the caller sets the logo. When empty it becomes null on
    /// saving.</summary>
    public CompanyTemplate ToOverride()
    {
        var t = ToTemplate();
        t.NoConfidentiality = NoConfidentiality ? true : null;
        t.NoLogo = NoLogo ? true : null;
        return t;
    }

    private string GlobalHint(string? value) =>
        GlobalUnknown ? Tr("Empty: value from the company template (currently not readable).")
        : string.IsNullOrWhiteSpace(value) ? Tr("Empty: nothing entered in the company template either.")
        : Tr($"Empty: from the company template – "
             + $"{string.Join(", ", value.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0))}");
}
