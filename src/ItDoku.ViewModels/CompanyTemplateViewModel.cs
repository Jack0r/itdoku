using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.ViewModels;

/// <summary>
/// Eingabefelder der Firmenvorlage mit Farbvorschau; eine Stelle für das Fenster „Firmenvorlage“ (global) und die Karte
/// „Firmenangaben für diesen Kunden“ im Schritt Redaktion.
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

    /// <summary>Eingegebene Farbe für die Vorschaufläche; null: leer oder ungültig.</summary>
    public string? ColorPreview => CompanyTemplate.NormalizeColor(AccentColor);

    /// <summary>Tatsächlich verwendete Farbe (nach der Lesbarkeitsregel); null: keine eigene Farbe.</summary>
    public string? UsedColor => AccentColors.From(AccentColor) is { Custom: true } c ? "#" + c.Title : null;

    /// <summary>Hinweis zur Farbe: ungültig, abgedunkelt oder unverändert verwendet.</summary>
    public string ColorNote =>
        string.IsNullOrWhiteSpace(AccentColor) ? EmptyColorNote
        : ColorPreview is null ? "Bitte als #RRGGBB angeben (z. B. #1F3864)."
        : AccentColors.AdjustmentNote(AccentColor) ?? "Wird so verwendet.";

    /// <summary>Hinweis bei leerer Farbe (Fenster: Standardfarben; Kundenkarte: Farbe der Firmenvorlage).</summary>
    protected virtual string EmptyColorNote => "Ohne Farbe: die Standardfarben.";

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

    /// <summary>Eingaben als Vorlage (leere Felder null); das Logo setzt der Aufrufer.</summary>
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

/// <summary>Ein gewähltes Logo von einem lokalen Laufwerk lesen und prüfen; eine Stelle für Kundenlogo und Firmenlogo.</summary>
public static class LogoFile
{
    /// <summary>Bytes und Meldung; Bytes null: nicht übernommen (Grund in der Meldung).</summary>
    public static (byte[]? Bytes, string Message) Read(string path)
    {
        // Wie beim Ausgabeordner: Eine Datei im Netzwerk zu lesen wäre eine Anmeldung ohne Zielbereich-Prüfung.
        if (!LocalPaths.IsLocal(path)) return (null, "Das Logo muss auf diesem Rechner oder dem Stick liegen, nicht im Netzwerk.");
        try
        {
            if (CustomerRedactions.ReadAtMost(path, CustomerRedactions.MaxLogoBytes) is not { } bytes)
                return (null, $"Das Logo ist größer als {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB.");
            if (CustomerRedactions.LogoName(bytes) is null) return (null, "Das Logo muss ein PNG- oder JPEG-Bild sein.");
            // Ohne Metadaten (EXIF, XMP, Kommentare, angehängte Daten): Sie gehörten sonst in jedes Dokument beim Kunden.
            if (ImageMetadata.Strip(bytes) is not { } clean) return (null, "Das Logo ist kein vollständiges PNG- oder JPEG-Bild.");
            return (clean, $"Neues Logo gewählt ({Path.GetFileName(path)}); wird beim Speichern übernommen.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, "Logo nicht lesbar: " + ex.Message);
        }
    }
}

/// <summary>
/// Fenster „Firmenvorlage“: firma.json und Firmenlogo im Ausgabeordner. Speichern schreibt sofort und wirkt auf alle künftigen
/// Dokumente dieses Ausgabeordners. Eine unlesbare oder neuere Datei wird nie überschrieben (Speichern bleibt gesperrt).
/// </summary>
public sealed partial class CompanyTemplateViewModel : CompanyFieldsItem
{
    private readonly string _outputRoot;
    private readonly IShell _shell;
    private string? _logoName;
    private byte[]? _pendingLogo;
    private bool _removeLogo;

    [ObservableProperty] public partial string Status { get; set; } = "";
    [ObservableProperty] public partial string LogoStatus { get; set; } = "Kein Firmenlogo.";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand))]
    public partial bool Blocked { get; set; }

    /// <summary>Speichern läuft (Dateien oft auf dem USB-Stick): Knöpfe gesperrt, die Oberfläche bleibt bedienbar.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ChooseLogoCommand), nameof(RemoveLogoCommand))]
    [NotifyPropertyChangedFor(nameof(Editable))]
    public partial bool Busy { get; set; }

    /// <summary>Felder und „Abbrechen“ nur, solange nicht gespeichert wird (Eingaben danach gingen sonst still verloren).</summary>
    public bool Editable => !Busy;

    /// <summary>Nach erfolgreichem Speichern (das Fenster schließt sich).</summary>
    public event EventHandler? Saved;

    public string OutputRoot => _outputRoot;

    /// <summary>Liest firma.json; nicht im UI-Thread aufrufen (der Ausgabeordner liegt oft auf dem Stick), siehe <see cref="LoadAsync"/>.</summary>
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
                Status = $"Die Firmenvorlage stammt von einer neueren ITDoku-Version (Aufbau {t.Version}); sie wird hier nicht geändert.";
            }
            LoadFields(t);
            _logoName = t?.Logo;
            LogoStatus = _logoName is null ? "Kein Firmenlogo." : $"Firmenlogo gespeichert ({_logoName}).";
        }
        catch (IOException ex)
        {
            Blocked = true;
            Status = "Die Firmenvorlage ließ sich nicht lesen und wird nicht überschrieben: " + ex.Message;
        }
    }

    /// <summary>Das Fenster vorbereiten, ohne den UI-Thread mit dem Lesen aufzuhalten.</summary>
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
        LogoStatus = _logoName is null ? "Kein Firmenlogo." : "Kein Firmenlogo (wird beim Speichern entfernt).";
    }

    /// <summary>Prüft, speichert und meldet <see cref="Saved"/>; bei einem Fehler bleibt das Fenster offen.</summary>
    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task SaveAsync()
    {
        var input = ToTemplate();
        if (input.Problems() is { Count: > 0 } problems)
        {
            Status = "Nicht gespeichert: " + string.Join(" ", problems);
            return;
        }
        var (pending, remove, logoName, root) = (_pendingLogo, _removeLogo, _logoName, _outputRoot);
        Busy = true;
        Status = "Speichere …";
        try
        {
            var result = await Task.Run(() => Store(root, input, pending, remove, logoName));
            _logoName = result.LogoName;
            if (result.Error is { } error)
            {
                Status = (result.FieldsSaved ? "Angaben gespeichert, Firmenlogo nicht übernommen: " : "Nicht gespeichert: ") + error;
                if (result.FieldsSaved) LogoStatus = _logoName is null ? "Kein Firmenlogo." : $"Firmenlogo gespeichert ({_logoName}).";
                return;
            }
            (_pendingLogo, _removeLogo) = (null, false);
            Status = "Gespeichert.";
        }
        finally
        {
            Busy = false;
        }
        Saved?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Ergebnis des Speicherns: Angaben gespeichert?, Fehlertext, danach gültiger Logo-Name.</summary>
    private sealed record StoreResult(bool FieldsSaved, string? Error, string? LogoName);

    /// <summary>Schreibt Angaben und Logo (nicht im UI-Thread). Das Logo bleibt bei einem Fehler vorgemerkt.</summary>
    private static StoreResult Store(string root, CompanyTemplate input, byte[]? pending, bool remove, string? logoName)
    {
        try
        {
            // Erst die Angaben (sie prüfen neuere Version und Verknüpfung), dann das Logo: Lehnt die Datei ab, bleibt das Logo.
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
                // Das andere Format erst löschen, wenn der neue Name eingetragen ist.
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
/// Karte „Firmenangaben für diesen Kunden“ im Schritt Redaktion: Ein leeres Feld übernimmt den Wert der Firmenvorlage (die
/// Hinweise zeigen ihn); bewusst leeren lassen sich nur Vertraulichkeitsvermerk und Firmenlogo. Das eigene Firmenlogo verwaltet
/// der Assistent (es ist eine Datei im Kundenordner).
/// </summary>
public sealed partial class CustomerCompanyItem : CompanyFieldsItem
{
    private CompanyTemplate? _global;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfidentialityEnabled))]
    public partial bool NoConfidentiality { get; set; }

    /// <summary>Mit „kein Vermerk“ hätte ein eingetragener Vermerk keine Wirkung.</summary>
    public bool ConfidentialityEnabled => !NoConfidentiality;
    [ObservableProperty] public partial bool NoLogo { get; set; }

    /// <summary>Hinweis, wenn die Firmenvorlage nicht lesbar ist (dann nimmt das Dokument die zuletzt angewandte Vorlage des Laufs).</summary>
    [ObservableProperty] public partial string GlobalProblem { get; set; } = "";

    public string NameHint => GlobalHint(_global?.Name);
    public string AddressHint => GlobalHint(_global?.Address);
    public string PhoneHint => GlobalHint(_global?.Phone);
    public string EmailHint => GlobalHint(_global?.Email);
    public string WebHint => GlobalHint(_global?.Web);
    public string ConfidentialityHint => GlobalHint(_global?.Confidentiality);

    /// <summary>Firmenlogo der Vorlage, falls dieser Kunde kein eigenes hat.</summary>
    public bool GlobalHasLogo => _global?.Logo is not null;

    /// <summary>true: Die Firmenvorlage ist nicht lesbar, die Hinweise können nichts über ihre Werte sagen.</summary>
    public bool GlobalUnknown => GlobalProblem.Length > 0;

    protected override string EmptyColorNote => GlobalUnknown ? "Ohne Farbe: die der Firmenvorlage." : _global?.AccentColor is { } c ? $"Ohne Farbe: die der Firmenvorlage ({c})." : "Ohne Farbe: die Standardfarben.";

    /// <summary>Gespeicherte Überschreibung des Kunden und die globale Vorlage (null: keine oder nicht lesbar).</summary>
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

    /// <summary>Eingaben samt Häkchen als Überschreibung; das Logo setzt der Aufrufer. Leer wird sie beim Speichern zu null.</summary>
    public CompanyTemplate ToOverride()
    {
        var t = ToTemplate();
        t.NoConfidentiality = NoConfidentiality ? true : null;
        t.NoLogo = NoLogo ? true : null;
        return t;
    }

    private string GlobalHint(string? value) =>
        GlobalUnknown ? "Leer: Wert aus der Firmenvorlage (derzeit nicht lesbar)."
        : string.IsNullOrWhiteSpace(value) ? "Leer: auch in der Firmenvorlage nichts eingetragen."
        : "Leer: aus der Firmenvorlage – " + string.Join(", ", value.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
}
