using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

/// <summary>
/// Firmenvorlage des Dienstleisters: Angaben, Akzentfarbe und Firmenlogo für Deckblatt, Kopf- und Fußzeile. Global als
/// firma.json im Ausgabeordner; dieselbe Klasse dient in der Redaktion als Überschreibung je Kunde (dort gilt ein leeres Feld als
/// „globaler Wert“). Das Design selbst steht fest im Code; einstellbar ist nur, was hier steht. Keine Geheimnisse; Telefon und
/// E-Mail können personenbezogen sein.
/// </summary>
public sealed class CompanyTemplate
{
    public const string FileName = "firma.json";
    public const int CurrentVersion = 1;

    /// <summary>Nur in firma.json gesetzt (Überschreibungen je Kunde tragen die Version der Redaktion).</summary>
    public int? Version { get; set; }
    public DateTimeOffset? Saved { get; set; }

    public string? Name { get; set; }
    /// <summary>Mehrzeilig (Straße, Ort).</summary>
    public string? Address { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
    public string? Web { get; set; }
    /// <summary>Akzentfarbe als #RRGGBB, wie eingegeben; die Renderer machen sie bei Bedarf lesbar (siehe AccentColors).</summary>
    public string? AccentColor { get; set; }
    /// <summary>Vermerk in der Fußzeile, z. B. „Vertraulich“.</summary>
    public string? Confidentiality { get; set; }
    /// <summary>Dateiname des Firmenlogos im selben Ordner (nur <see cref="CompanyTemplates.LogoNames"/>); null: keins.</summary>
    public string? Logo { get; set; }

    /// <summary>Nur je Kunde: bewusst kein Vertraulichkeitsvermerk, auch wenn die Firmenvorlage einen hat. null: nein.</summary>
    public bool? NoConfidentiality { get; set; }
    /// <summary>Nur je Kunde: bewusst kein Firmenlogo, auch wenn die Firmenvorlage eins hat. null: nein.</summary>
    public bool? NoLogo { get; set; }

    [JsonIgnore]
    public bool IsEmpty => Fields.All(f => string.IsNullOrWhiteSpace(f.Get(this))) && Logo is null && NoConfidentiality is null && NoLogo is null;

    /// <summary>Alle Textfelder mit Bezeichnung und Höchstlänge: eine Stelle für Grenzen, Zusammenführen und Oberfläche.</summary>
    public static readonly IReadOnlyList<(string Label, int Max, Func<CompanyTemplate, string?> Get, Action<CompanyTemplate, string?> Set)> Fields =
    [
        ("Firmenname", RedactionLimits.MaxShortText, t => t.Name, (t, v) => t.Name = v),
        ("Anschrift", MaxAddress, t => t.Address, (t, v) => t.Address = v),
        ("Telefon", RedactionLimits.MaxShortText, t => t.Phone, (t, v) => t.Phone = v),
        ("E-Mail", RedactionLimits.MaxShortText, t => t.Email, (t, v) => t.Email = v),
        ("Web", RedactionLimits.MaxShortText, t => t.Web, (t, v) => t.Web = v),
        ("Akzentfarbe", RedactionLimits.MaxShortText, t => t.AccentColor, (t, v) => t.AccentColor = v),
        ("Vertraulichkeitsvermerk", RedactionLimits.MaxShortText, t => t.Confidentiality, (t, v) => t.Confidentiality = v),
    ];

    public const int MaxAddress = 2_000;

    /// <summary>Feldweise: Wert des Kunden, sonst der globale. Das Logo wählt <see cref="CompanyTemplates"/> (es sind Dateien).</summary>
    public static CompanyTemplate Merge(CompanyTemplate? global, CompanyTemplate? customer)
    {
        var merged = new CompanyTemplate();
        foreach (var f in Fields)
            f.Set(merged, Filled(customer is null ? null : f.Get(customer)) ?? Filled(global is null ? null : f.Get(global)));
        // Leeren geht nur beim Vermerk (und beim Logo, siehe ReportWriter): Die übrigen Angaben fehlen kaum je gewollt.
        if (customer?.NoConfidentiality == true) merged.Confidentiality = null;
        return merged;
    }

    private static string? Filled(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    /// <summary>„#RRGGBB“ in Großbuchstaben; auch ohne „#“. null: leer oder keine gültige Farbe.</summary>
    public static string? NormalizeColor(string? text)
    {
        var s = text?.Trim().TrimStart('#');
        // Genau sechs Hexziffern: Die Farbe landet unverändert in Word-XML und CSS (TryParse ließe Leerraum durch).
        if (s is not { Length: 6 } || !s.All(char.IsAsciiHexDigit)) return null;
        return "#" + s.ToUpperInvariant();
    }

    /// <summary>Eingabefehler als Meldungen (Länge, Farbe); leer: gültig.</summary>
    public IReadOnlyList<string> Problems()
    {
        var problems = Fields.Where(f => f.Get(this) is { } v && v.Length > f.Max)
            .Select(f => $"{f.Label}: länger als {f.Max} Zeichen, bitte kürzen.").ToList();
        if (!string.IsNullOrWhiteSpace(AccentColor) && NormalizeColor(AccentColor) is null)
            problems.Add("Akzentfarbe: bitte als #RRGGBB angeben (z. B. #1F3864).");
        return problems;
    }

    /// <summary>
    /// Leere Felder als null, Ränder weg, gültige Farbe vereinheitlicht. Eine ungültige Farbe bleibt stehen, damit
    /// <see cref="Problems"/> sie meldet, statt still die Standardfarben zu nehmen.
    /// </summary>
    internal void Normalize()
    {
        foreach (var f in Fields) f.Set(this, Filled(f.Get(this)?.Trim()));
        AccentColor = NormalizeColor(AccentColor) ?? AccentColor;
        if (Logo is not null && !CompanyTemplates.LogoNames.Contains(Logo)) Logo = null;
        // Nur „ja“ wird gespeichert; „nein“ ist dasselbe wie nicht gesetzt.
        if (NoConfidentiality != true) NoConfidentiality = null;
        if (NoLogo != true) NoLogo = null;
    }

    /// <summary>Überschreibung je Kunde bereinigt; null, wenn sie nichts enthält (eine Stelle für Lesen und Speichern der Redaktion).</summary>
    internal static CompanyTemplate? CleanOverride(CompanyTemplate? company)
    {
        if (company is null) return null;
        company.Normalize();
        (company.Version, company.Saved) = (null, null);
        return company.IsEmpty ? null : company;
    }

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);
}

/// <summary>
/// Lesen und Schreiben von firma.json und des Firmenlogos; dieselben Regeln wie bei kunde.json und redaktion.json: keine
/// Verknüpfungen, Schreiben über eine Zwischendatei, eine unlesbare oder neuere Datei wird nie überschrieben.
/// </summary>
public static class CompanyTemplates
{
    private static readonly Lock WriteLock = new();

    /// <summary>Feste Namen: Das Logo liegt immer neben der Datei, nie ein Pfad aus ihr.</summary>
    public static readonly IReadOnlyList<string> LogoNames = ["firmenlogo.png", "firmenlogo.jpg"];

    /// <summary>Die Datei enthält nur kurze Angaben; alles darüber ist kaputt oder fremd.</summary>
    public const int MaxFileBytes = 1024 * 1024;

    /// <summary>
    /// Kopie der wirksamen Vorlage im Laufordner unter eigenen Namen: Ein falsch gewählter Laufordner (Kunden- oder Ausgabeordner)
    /// darf firma.json und das Firmenlogo nie überschreiben oder löschen.
    /// </summary>
    public const string CopyFileName = "vorlage.json";
    public static readonly IReadOnlyList<string> CopyLogoNames = ["vorlage-logo.png", "vorlage-logo.jpg"];

    public static string PathIn(string directory) => Path.Combine(directory, CompanyTemplate.FileName);

    /// <summary>firma.json aus einem Ordner (Ausgabeordner); null, wenn es keine gibt. Unlesbar oder ungültig: IOException.</summary>
    public static CompanyTemplate? LoadFrom(string directory) => Read(directory, CompanyTemplate.FileName);

    /// <summary>Kopie im Laufordner (<see cref="CopyFileName"/>); null, wenn der Lauf ohne Vorlage erzeugt wurde.</summary>
    public static CompanyTemplate? LoadCopy(string runDirectory) => Read(runDirectory, CopyFileName);

    private static CompanyTemplate? Read(string directory, string fileName)
    {
        if (LocalPaths.IsLink(directory)) throw new IOException($"{directory} ist eine Verknüpfung: Firmenvorlage nicht gelesen.");
        var path = Path.Combine(directory, fileName);
        if (LocalPaths.IsLink(path)) throw new IOException($"{path} ist eine Verknüpfung: nicht gelesen.");
        if (!File.Exists(path)) return null;
        try
        {
            var bytes = CustomerRedactions.ReadAtMost(path, MaxFileBytes)
                        ?? throw new IOException($"{path} ist größer als {MaxFileBytes / 1024 / 1024} MB: nicht gelesen. Die Datei bleibt unverändert.");
            var template = JsonSerializer.Deserialize<CompanyTemplate>(CustomerRedactions.DecodeText(bytes), RunStore.Json)
                           ?? throw new IOException($"{path} ist leer.");
            template.Normalize();
            if (template.Problems() is { Count: > 0 } problems)
                throw new IOException($"{path} enthält ungültige Angaben: {string.Join(" ", problems)} Die Datei bleibt unverändert.");
            return template;
        }
        catch (JsonException ex)
        {
            throw new IOException($"{path} ist nicht lesbar ({ex.Message}). Die Datei bleibt unverändert; bitte prüfen oder umbenennen.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException($"{path}: kein Zugriff ({ex.Message}).", ex);
        }
    }

    /// <summary>Liest frisch, ändert und schreibt als Ganzes; eine unlesbare oder neuere Datei wird nie überschrieben.</summary>
    public static CompanyTemplate Update(string outputRoot, Action<CompanyTemplate> change)
    {
        lock (WriteLock)
        {
            var template = LoadFrom(outputRoot) ?? new CompanyTemplate();
            if (template.Version > CompanyTemplate.CurrentVersion)
                throw new IOException($"{PathIn(outputRoot)} stammt von einer neueren ITDoku-Version (Aufbau {template.Version}): nicht überschrieben.");
            change(template);
            // Die Häkchen gelten nur je Kunde; in der globalen Datei hätten sie keine Wirkung.
            (template.NoConfidentiality, template.NoLogo) = (null, null);
            template.Normalize();
            if (template.Problems() is { Count: > 0 } problems)
                throw new InvalidDataException("Firmenvorlage nicht gespeichert: " + string.Join(" ", problems));
            template.Version = CompanyTemplate.CurrentVersion;
            template.Saved = DateTimeOffset.Now;
            AtomicFile.CreateDirectory(outputRoot);
            AtomicFile.RemoveStaleTemps(outputRoot);
            AtomicFile.WriteText(PathIn(outputRoot), template.ToJson());
            return template;
        }
    }

    /// <summary>
    /// Übernimmt ein Firmenlogo (PNG oder JPEG, am Dateikopf geprüft, höchstens 2 MB) in den Ordner und liefert den Dateinamen
    /// für <see cref="CompanyTemplate.Logo"/>; das andere Format wird entfernt.
    /// </summary>
    /// <param name="removeOthers">false: Das andere Format bleibt, bis der Aufrufer den neuen Namen eingetragen hat (dann
    /// <see cref="RemoveLogos"/> mit keep); sonst zeigte ein gescheitertes Eintragen auf eine gelöschte Datei.</param>
    public static string ImportLogo(string directory, byte[] content, bool removeOthers = true)
    {
        var name = LogoName(content) ?? throw new InvalidDataException("Das Logo muss ein PNG- oder JPEG-Bild sein.");
        if (content.Length > CustomerRedactions.MaxLogoBytes)
            throw new InvalidDataException($"Das Logo ist größer als {CustomerRedactions.MaxLogoBytes / 1024 / 1024} MB.");
        // Gespeichert wird nur bereinigt, gleich über welchen Weg das Logo kommt.
        content = ImageMetadata.Strip(content) ?? throw new InvalidDataException("Das Logo ist kein vollständiges PNG- oder JPEG-Bild.");
        if (LocalPaths.IsLink(directory)) throw new IOException($"{directory} ist eine Verknüpfung: Logo nicht gespeichert.");
        AtomicFile.CreateDirectory(directory);
        AtomicFile.Write(Path.Combine(directory, name), content);
        if (removeOthers) RemoveLogos(directory, keep: name);
        return name;
    }

    /// <summary>Firmenlogo-Dateien im Ordner entfernen (nur gewöhnliche Dateien unter den festen Namen).</summary>
    public static void RemoveLogos(string directory, string? keep = null) => Remove(directory, LogoNames.Where(n => n != keep));

    /// <summary>Nur gewöhnliche Dateien; eine Verknüpfung unter dem Namen wird nie angefasst.</summary>
    private static void Remove(string directory, IEnumerable<string> names)
    {
        // Unabhängig von der Reihenfolge der Aufrufer: in einem verknüpften Ordner nie etwas löschen.
        if (LocalPaths.IsLink(directory)) return;
        foreach (var name in names)
        {
            var path = Path.Combine(directory, name);
            if (!LocalPaths.IsLink(path) && File.Exists(path)) File.Delete(path);
        }
    }

    /// <summary>Das eingetragene Firmenlogo; null, wenn keins eingetragen, keins da oder es nicht (mehr) gültig ist.</summary>
    public static byte[]? ReadLogo(string directory, CompanyTemplate? template) =>
        template?.Logo is { } name && LogoNames.Contains(name) ? ReadImage(directory, name, n => n) : null;

    /// <summary>Logo der Kopie im Laufordner (das Format steht im Dateinamen); null: keins.</summary>
    public static byte[]? ReadCopyLogo(string runDirectory) =>
        CopyLogoNames.Select(n => ReadImage(runDirectory, n, CopyName)).FirstOrDefault(b => b is not null);

    /// <summary>Bild unter festem Namen; null, wenn es fehlt, eine Verknüpfung ist oder sein Inhalt nicht zum Namen passt.</summary>
    private static byte[]? ReadImage(string directory, string name, Func<string, string> nameOf)
    {
        var path = Path.Combine(directory, name);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            var bytes = CustomerRedactions.ReadAtMost(path, CustomerRedactions.MaxLogoBytes);
            // Auch früher übernommene Logos ohne Metadaten ins Dokument; ein nicht lesbarer Aufbau gilt als ungültig (sonst
            // kämen gerade dann die Metadaten mit).
            return bytes is not null && LogoName(bytes) is { } n && nameOf(n) == name ? ImageMetadata.Strip(bytes) : null;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException($"{path}: kein Zugriff ({ex.Message}).", ex);
        }
    }

    private static string CopyName(string logoName) => logoName.Replace("firmenlogo", "vorlage-logo", StringComparison.Ordinal);

    /// <summary>
    /// Die beim Erzeugen wirksame Vorlage (schon zusammengeführt) samt Logo als Kopie im Laufordner: Der Laufvergleich (und ein
    /// Neuschreiben, wenn es keine Vorlage mehr gibt, z. B. bei einem verschobenen Lauf) zeigt dasselbe Dokument wie zuletzt.
    /// </summary>
    public static void WriteCopy(string runDirectory, CompanyTemplate template, byte[]? logo)
    {
        var copy = JsonSerializer.Deserialize<CompanyTemplate>(template.ToJson(), RunStore.Json)!;
        copy.Logo = null;
        copy.Version = CompanyTemplate.CurrentVersion;
        var logoName = logo is not null && LogoName(logo) is { } n ? CopyName(n) : null;
        if (logoName is not null) AtomicFile.Write(Path.Combine(runDirectory, logoName), logo!);
        AtomicFile.WriteText(Path.Combine(runDirectory, CopyFileName), copy.ToJson());
        Remove(runDirectory, CopyLogoNames.Where(x => x != logoName));
    }

    /// <summary>Kopie samt Logo entfernen (die Vorlage ist leer geworden).</summary>
    public static void RemoveCopy(string runDirectory) => Remove(runDirectory, [CopyFileName, .. CopyLogoNames]);

    /// <summary>Dateiname nach dem Dateikopf; null: weder PNG noch JPEG.</summary>
    public static string? LogoName(ReadOnlySpan<byte> content) =>
        CustomerRedactions.LogoName(content) is { } n ? "firmen" + n : null;
}
