using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Redaktion des Dokuments je Kunde (redaktion.json im Kundenordner neben kunde.json): was der Techniker am Dokument von Hand
/// festlegt und was jeder neue Lauf übernimmt. Gespeichert neben, nicht im Dokument, damit ein Neulauf die Arbeit nicht überschreibt.
/// Keine Geheimnisse; Ansprechpartner sind personenbezogen und bleiben wie alle Kundendaten im Kundenordner.
/// </summary>
public sealed class CustomerRedaction
{
    public const string FileName = "redaktion.json";
    /// <summary>
    /// 2: mit Firmenangaben je Kunde (<see cref="Company"/>); 3: zusätzlich mit „kein Vermerk“ oder „kein Firmenlogo“. Ein älteres
    /// ITDoku überschreibt die Datei dann nicht (es kennte die Angaben nicht und verlöre sie). Ohne sie bleibt 1 bzw. 2.
    /// </summary>
    public const int CurrentVersion = 3;

    public int Version { get; set; } = CurrentVersion;
    public string Customer { get; set; } = "";
    public DateTimeOffset? Saved { get; set; }

    /// <summary>Text am Anfang des Dokuments (Kapitel „Einleitung“); leer: kein Kapitel.</summary>
    public string? Introduction { get; set; }
    /// <summary>Je Kapitel (feste Kennung, siehe DocumentBuilder): ausgeblendet, eigene Einleitung und Bewertung.</summary>
    public List<ChapterRedaction> Chapters { get; set; } = [];
    /// <summary>Ausgeblendete Geräte mit den Merkmalen, an denen sie in späteren Läufen wiedererkannt werden.</summary>
    public List<HiddenDevice> HiddenDevices { get; set; } = [];
    public List<RedactionContact> Contacts { get; set; } = [];
    /// <summary>Dateiname des Logos im Kundenordner (nur <see cref="CustomerRedactions.LogoNames"/>); null: kein Logo.</summary>
    public string? Logo { get; set; }

    /// <summary>Entscheidungen zu Befundvorschlägen je Schlüssel (übernommen oder verworfen); offene stehen nicht darin.</summary>
    public List<FindingChoice> Findings { get; set; } = [];
    /// <summary>Befunde, die der Techniker selbst einträgt (ohne Regel).</summary>
    public List<ManualFinding> ManualFindings { get; set; } = [];
    /// <summary>Schwellen der Befundregeln für diesen Kunden; leer: Standard.</summary>
    public FindingThresholds Thresholds { get; set; } = new();
    /// <summary>
    /// Firmenangaben nur für diesen Kunden; jedes leere Feld gilt als Wert der Firmenvorlage im Ausgabeordner. Ein eigenes
    /// Firmenlogo gilt nur, wenn <see cref="CompanyTemplate.Logo"/> es nennt und es als firmenlogo.png/.jpg im Kundenordner liegt.
    /// null: alles wie die Firmenvorlage.
    /// </summary>
    public CompanyTemplate? Company { get; set; }

    public FindingChoice? Finding(string key) => Findings.FirstOrDefault(f => string.Equals(f.Key, key, StringComparison.OrdinalIgnoreCase));

    public ChapterRedaction? Chapter(string id) => Chapters.FirstOrDefault(c => string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);

    /// <summary>
    /// Überschrittene Grenzen (<see cref="RedactionLimits"/>) als Meldungen, je Feldart eine; leer, wenn alles passt. Längen
    /// werden nur bei Eingaben geprüft: Schlüssel von Vorschlägen sowie Bezeichnung und Merkmale ausgeblendeter Geräte stammen
    /// vom Gerät, ein überlanger Wert dort würde sonst jedes Speichern verhindern, ohne dass man etwas tun kann. Für sie gilt
    /// nur die Größe der Datei.
    /// </summary>
    public IReadOnlyList<string> LimitProblems()
    {
        var problems = new List<string>();
        var tooLong = new Dictionary<string, (int Count, int Max)>();
        void Count(string what, int count, int max)
        {
            if (count > max) problems.Add($"{what}: {count} Einträge, höchstens {max}.");
        }
        void Text(string what, string? text, int max)
        {
            if (text is null || text.Length <= max) return;
            tooLong[what] = (tooLong.GetValueOrDefault(what).Count + 1, max);
        }
        Text("Einleitung", Introduction, RedactionLimits.MaxLongText);
        Count("Kapitel", Chapters.Count, RedactionLimits.MaxChapters);
        foreach (var c in Chapters)
        {
            Text("Kennung eines Kapitels", c.Id, RedactionLimits.MaxShortText);
            Text("Einleitung eines Kapitels", c.Introduction, RedactionLimits.MaxLongText);
            Text("Bewertung eines Kapitels", c.Assessment, RedactionLimits.MaxLongText);
        }
        Count("Ausgeblendete Geräte", HiddenDevices.Count, RedactionLimits.MaxHiddenDevices);
        if (HiddenDevices.Any(d => new[] { d.Serials, d.Macs, d.Names, d.Addresses }.Any(l => l.Count > RedactionLimits.MaxDeviceFacts)))
            problems.Add($"Ein ausgeblendetes Gerät hat mehr als {RedactionLimits.MaxDeviceFacts} Merkmale einer Art.");
        Count("Ansprechpartner", Contacts.Count, RedactionLimits.MaxContacts);
        foreach (var c in Contacts)
            foreach (var v in new[] { c.Name, c.Role, c.Phone, c.Email })
                Text("Angabe eines Ansprechpartners", v, RedactionLimits.MaxShortText);
        Text("Logo", Logo, RedactionLimits.MaxShortText);
        Count("Entscheidungen zu Befundvorschlägen", Findings.Count, RedactionLimits.MaxFindingChoices);
        foreach (var f in Findings)
            Text("Empfehlung zu einem Befundvorschlag", f.Recommendation, RedactionLimits.MaxFindingText);
        Count("Eigene Befunde", ManualFindings.Count, RedactionLimits.MaxManualFindings);
        foreach (var m in ManualFindings)
        {
            Text("Text eines eigenen Befunds", m.Text, RedactionLimits.MaxFindingText);
            Text("Betreff eines eigenen Befunds", m.Subject, RedactionLimits.MaxShortText);
            Text("Empfehlung eines eigenen Befunds", m.Recommendation, RedactionLimits.MaxFindingText);
        }
        if (Company is not null) problems.AddRange(Company.Problems().Select(p => "Firmenangaben des Kunden – " + p));
        foreach (var (what, (count, max)) in tooLong)
            problems.Add(count == 1 ? $"{what}: länger als {max} Zeichen, bitte kürzen." : $"{what}: {count}-mal länger als {max} Zeichen, bitte kürzen.");
        return problems;
    }
}

/// <summary>
/// Grenzen der Redaktion: Die Datei ist von Hand bearbeitbar und wird in jedes Dokument übernommen; eine riesige oder
/// beschädigte Datei soll Speicher und Dokument nicht sprengen. Großzügig gewählt, weit über normalem Gebrauch; bewusst keine
/// Einstellung (Schutzgrenze wie die Größe des Logos).
/// </summary>
public static class RedactionLimits
{
    public const int MaxFileBytes = 8 * 1024 * 1024;
    /// <summary>Einleitung des Dokuments, Einleitung und Bewertung je Kapitel.</summary>
    public const int MaxLongText = 20_000;
    /// <summary>Text und Empfehlung eines Befunds.</summary>
    public const int MaxFindingText = 4_000;
    /// <summary>Ansprechpartner, Betreff, Kennung eines Kapitels.</summary>
    public const int MaxShortText = 500;
    public const int MaxChapters = 100;
    public const int MaxHiddenDevices = 5_000;
    public const int MaxDeviceFacts = 100;
    public const int MaxContacts = 50;
    /// <summary>Eine Entscheidung braucht eingerückt etwa 150–300 Bytes: So bleibt die Datei unter <see cref="MaxFileBytes"/>.</summary>
    public const int MaxFindingChoices = 20_000;
    public const int MaxManualFindings = 1_000;
}

public sealed class ChapterRedaction
{
    public string Id { get; set; } = "";
    public bool Hidden { get; set; }
    /// <summary>Steht am Anfang des Kapitels.</summary>
    public string? Introduction { get; set; }
    /// <summary>Steht am Ende des Kapitels unter „Bewertung“.</summary>
    public string? Assessment { get; set; }

    public bool IsEmpty => !Hidden && string.IsNullOrWhiteSpace(Introduction) && string.IsNullOrWhiteSpace(Assessment);
}

/// <summary>Merkmale wie im Laufvergleich: Seriennummer vor MAC vor Name vor Adresse.</summary>
public sealed class HiddenDevice
{
    /// <summary>Anzeigename beim Ausblenden (nur für die Liste, nie zum Wiedererkennen).</summary>
    public string Label { get; set; } = "";
    public List<string> Serials { get; set; } = [];
    public List<string> Macs { get; set; } = [];
    public List<string> Names { get; set; } = [];
    public List<string> Addresses { get; set; } = [];
}

public enum ContactSide { Customer, Provider }

public enum FindingPriority { High, Medium, Low }

public enum FindingDecision { Accepted, Rejected }

/// <summary>Entscheidung zu einem Vorschlag; gilt über Läufe hinweg, weil der Schlüssel nur Regel, Gerät und Objekt enthält.</summary>
public sealed class FindingChoice
{
    public string Key { get; set; } = "";
    public FindingDecision Decision { get; set; }
    /// <summary>Eigene Priorität; null: die der Regel.</summary>
    public FindingPriority? Priority { get; set; }
    /// <summary>Eigene Empfehlung; null: die der Regel.</summary>
    public string? Recommendation { get; set; }
}

public sealed class ManualFinding
{
    public FindingPriority Priority { get; set; } = FindingPriority.Medium;
    public string Text { get; set; } = "";
    public string? Subject { get; set; }
    public string? Recommendation { get; set; }
}

/// <summary>
/// Schwellen der Befundregeln je Kunde; null: Standard. Die Standards entsprechen den Hinweisen, die das Dokument schon gibt
/// (10 % frei; USV-Batteriealter aus dem Lauf), sonst üblichen Werten.
/// </summary>
public sealed class FindingThresholds
{
    public const int DefaultSnapshotDays = 30;
    public const int DefaultCertificateDays = 30;
    public const int DefaultLicenseDays = 60;
    public const int DefaultFreePercent = 10;
    public const int DefaultConfigBackupDays = 7;
    public const int DefaultKrbtgtDays = 180;
    public const int DefaultHotfixDays = 60;
    public const int DefaultDefenderDays = 7;

    public int? SnapshotDays { get; set; }
    /// <summary>null: die USV-Schwelle des Laufs (wie der Hinweis im USV-Kapitel).</summary>
    public int? UpsBatteryYears { get; set; }
    public int? CertificateDays { get; set; }
    public int? LicenseDays { get; set; }
    public int? FreePercent { get; set; }
    public int? ConfigBackupDays { get; set; }
    public int? KrbtgtDays { get; set; }
    public int? HotfixDays { get; set; }
    public int? DefenderDays { get; set; }

    /// <summary>Alle Schwellen mit Grenzen: eine Stelle für Prüfung, Bereinigung und Oberfläche.</summary>
    /// <remarks>Default null: beim USV-Batteriealter die Schwelle des Laufs.</remarks>
    public static readonly IReadOnlyList<(string Label, string Unit, int? Default, int Min, int Max, Func<FindingThresholds, int?> Get, Action<FindingThresholds, int?> Set)> Fields =
    [
        ("Snapshot-Alter", "Tage", DefaultSnapshotDays, 1, 3650, t => t.SnapshotDays, (t, v) => t.SnapshotDays = v),
        ("USV-Batteriealter", "Jahre", null, 1, 15, t => t.UpsBatteryYears, (t, v) => t.UpsBatteryYears = v),
        ("Zertifikatsablauf", "Tage", DefaultCertificateDays, 1, 3650, t => t.CertificateDays, (t, v) => t.CertificateDays = v),
        ("Lizenzablauf", "Tage", DefaultLicenseDays, 1, 3650, t => t.LicenseDays, (t, v) => t.LicenseDays = v),
        ("Freier Platz", "%", DefaultFreePercent, 1, 99, t => t.FreePercent, (t, v) => t.FreePercent = v),
        ("Konfigurationssicherung", "Tage", DefaultConfigBackupDays, 1, 3650, t => t.ConfigBackupDays, (t, v) => t.ConfigBackupDays = v),
        ("krbtgt-Kennwort", "Tage", DefaultKrbtgtDays, 1, 3650, t => t.KrbtgtDays, (t, v) => t.KrbtgtDays = v),
        ("Windows-Updates", "Tage", DefaultHotfixDays, 1, 3650, t => t.HotfixDays, (t, v) => t.HotfixDays = v),
        ("Defender-Signaturen", "Tage", DefaultDefenderDays, 1, 3650, t => t.DefenderDays, (t, v) => t.DefenderDays = v),
    ];

    /// <summary>Fehler als Text; leer: gültig.</summary>
    public IEnumerable<string> Validate() =>
        Fields.Where(f => f.Get(this) is { } v && (v < f.Min || v > f.Max)).Select(f => $"{f.Label}: {f.Min} bis {f.Max} {f.Unit}.");

    /// <summary>Werte außerhalb der Grenzen gelten als Standard.</summary>
    public void Sanitize()
    {
        foreach (var f in Fields)
            if (f.Get(this) is { } v && (v < f.Min || v > f.Max)) f.Set(this, null);
    }
}

public sealed class RedactionContact
{
    public ContactSide Side { get; set; }
    public string Name { get; set; } = "";
    public string? Role { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
}

/// <summary>Lesen und Schreiben von redaktion.json und des Logos; dieselben Regeln wie bei kunde.json.</summary>
public static class CustomerRedactions
{
    private static readonly Lock WriteLock = new();

    /// <summary>Feste Dateinamen: Das Logo liegt immer im Kundenordner, nie ein Pfad aus der Datei.</summary>
    public static readonly IReadOnlyList<string> LogoNames = ["logo.png", "logo.jpg"];

    /// <summary>Obergrenze fürs Logo: Es steht in jedem Dokument (Word und als Daten in der HTML-Datei).</summary>
    public const int MaxLogoBytes = 2 * 1024 * 1024;

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, CustomerRedaction.FileName);

    /// <summary>Redaktion des Kunden; null, wenn es keine gibt. Unlesbar oder fremd: IOException.</summary>
    public static CustomerRedaction? Load(string outputRoot, string customer) => LoadFrom(RunStore.CustomerDirectory(outputRoot, customer), customer);

    /// <summary>Wie <see cref="Load"/>, aus einem Ordner: dem Kundenordner oder der Kopie im Laufordner.</summary>
    public static CustomerRedaction? LoadFrom(string dir, string customer)
    {
        // Wie beim Kundenprofil: Ein Ordner als Verknüpfung kann auf eine Freigabe zeigen.
        if (LocalPaths.IsLink(dir)) throw new IOException($"{dir} ist eine Verknüpfung: Redaktion nicht gelesen.");
        var path = PathIn(dir);
        var redaction = Read(path);
        if (redaction is not null && !CustomerProfiles.SameCustomer(redaction.Customer, customer))
            throw new IOException($"{path} gehört zum Kunden „{redaction.Customer}“ (gleicher Ordnername).");
        return redaction;
    }

    /// <summary>Liest frisch, ändert und schreibt als Ganzes; eine unlesbare oder neuere Datei wird nie überschrieben.</summary>
    public static CustomerRedaction Update(string outputRoot, string customer, Action<CustomerRedaction> change)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        lock (WriteLock)
        {
            var redaction = Load(outputRoot, customer) ?? new CustomerRedaction { Customer = customer };
            if (redaction.Version > CustomerRedaction.CurrentVersion)
                throw new IOException($"{PathIn(dir)} stammt von einer neueren ITDoku-Version (Aufbau {redaction.Version}): nicht überschrieben.");
            var name = redaction.Customer.Length > 0 ? redaction.Customer : customer;
            change(redaction);
            redaction.Customer = name;
            redaction.Chapters = redaction.Chapters.Where(c => !c.IsEmpty).ToList();
            redaction.Company = CompanyTemplate.CleanOverride(redaction.Company);
            if (redaction.LimitProblems() is { Count: > 0 } problems)
                throw new InvalidDataException("Ungültige Redaktion: " + string.Join(" ", problems));
            // Aufbau 2 nur mit Firmenangaben: Nur dann verlöre ein älteres ITDoku beim Speichern etwas und darf nicht überschreiben.
            redaction.Version = redaction.Company switch
            {
                null => 1,
                { NoConfidentiality: true } or { NoLogo: true } => 3,
                _ => 2,
            };
            redaction.Saved = DateTimeOffset.Now;
            var json = redaction.ToJson();
            // Nie eine Datei schreiben, die das Lesen danach ablehnt: Die Redaktion wäre dann gesperrt.
            if (Encoding.UTF8.GetByteCount(json) > RedactionLimits.MaxFileBytes)
                throw new InvalidDataException($"Zu groß für die Redaktion: Die Datei würde größer als {RedactionLimits.MaxFileBytes / 1024 / 1024} MB.");
            AtomicFile.CreateDirectory(dir);
            AtomicFile.RemoveStaleTemps(dir);
            AtomicFile.WriteText(PathIn(dir), json);
            return redaction;
        }
    }

    /// <summary>
    /// Übernimmt ein Logo (PNG oder JPEG, geprüft am Dateikopf, nicht an der Endung) in den Kundenordner und liefert den
    /// Dateinamen für <see cref="CustomerRedaction.Logo"/>. Das andere Format wird entfernt, damit nur ein Logo daliegt.
    /// </summary>
    public static string ImportLogo(string outputRoot, string customer, byte[] content)
    {
        var name = LogoName(content) ?? throw new InvalidDataException("Das Logo muss ein PNG- oder JPEG-Bild sein.");
        if (content.Length > MaxLogoBytes) throw new InvalidDataException($"Das Logo ist größer als {MaxLogoBytes / 1024 / 1024} MB.");
        // Gespeichert wird nur bereinigt, gleich über welchen Weg das Logo kommt.
        content = ImageMetadata.Strip(content) ?? throw new InvalidDataException("Das Logo ist kein vollständiges PNG- oder JPEG-Bild.");
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        if (LocalPaths.IsLink(dir)) throw new IOException($"{dir} ist eine Verknüpfung: Logo nicht gespeichert.");
        AtomicFile.CreateDirectory(dir);
        AtomicFile.Write(Path.Combine(dir, name), content);
        RemoveOtherLogos(dir, name);
        return name;
    }

    /// <summary>
    /// Kopie der beim Erzeugen angewandten Redaktion samt Logo im Laufordner: Ein späteres Neuschreiben (Laufvergleich,
    /// <c>report</c>) zeigt dasselbe Dokument, auch wenn sich die Redaktion des Kunden inzwischen geändert hat.
    /// </summary>
    public static void WriteCopy(string runDirectory, CustomerRedaction redaction, byte[]? logo)
    {
        var name = logo is null ? null : LogoName(logo);
        var copy = JsonSerializer.Deserialize<CustomerRedaction>(redaction.ToJson(), RunStore.Json)!;
        copy.Logo = name;
        if (name is not null) AtomicFile.Write(Path.Combine(runDirectory, name), logo!);
        AtomicFile.WriteText(PathIn(runDirectory), copy.ToJson());
        RemoveOtherLogos(runDirectory, name);
    }

    /// <summary>Nur eine gewöhnliche Datei löschen; eine Verknüpfung unter dem Namen wird nie angefasst.</summary>
    private static void RemoveOtherLogos(string dir, string? keep)
    {
        foreach (var other in LogoNames.Where(n => n != keep))
        {
            var path = Path.Combine(dir, other);
            if (!LocalPaths.IsLink(path) && File.Exists(path)) File.Delete(path);
        }
    }

    /// <summary>Das Logo des Kunden; null, wenn keins eingetragen, keins da oder es nicht (mehr) gültig ist.</summary>
    public static byte[]? ReadLogo(string customerDirectory, CustomerRedaction redaction)
    {
        if (redaction.Logo is not { } name || !LogoNames.Contains(name)) return null;
        var path = Path.Combine(customerDirectory, name);
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            var bytes = ReadAtMost(path, MaxLogoBytes);
            // Auch früher übernommene Logos ohne Metadaten ins Dokument; ein nicht lesbarer Aufbau gilt als ungültig (sonst
            // kämen gerade dann die Metadaten mit).
            return bytes is not null && LogoName(bytes) == name ? ImageMetadata.Strip(bytes) : null;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException($"{path}: kein Zugriff ({ex.Message}).", ex);
        }
    }

    /// <summary>
    /// Liest eine Datei in einem Zug und höchstens <paramref name="max"/> Bytes; null, wenn sie größer ist. Die Größe wird beim
    /// Lesen geprüft, nicht vorher: Die Datei kann sich dazwischen ändern.
    /// </summary>
    public static byte[]? ReadAtMost(string path, int max)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        // Puffer nach der aktuellen Größe, nicht nach der Grenze: sonst jedes Mal 8 MB für eine kleine Datei.
        using var content = new MemoryStream((int)Math.Min(stream.Length, max) + 1);
        var chunk = new byte[81_920];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (content.Length + read > max) return null;
            content.Write(chunk, 0, read);
        }
        return content.ToArray();
    }

    /// <summary>
    /// Text nach Byte-Order-Mark (UTF-8, UTF-16, UTF-32), sonst UTF-8: Von Hand mit Windows PowerShell 5.1 gespeicherte Dateien
    /// sind UTF-16 und sollen lesbar bleiben.
    /// </summary>
    internal static string DecodeText(byte[] bytes)
    {
        using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    /// <summary>Dateiname nach dem Dateikopf; null: weder PNG noch JPEG.</summary>
    public static string? LogoName(ReadOnlySpan<byte> content) =>
        content.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) ? "logo.png"
        : content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ? "logo.jpg"
        : null;

    private static CustomerRedaction? Read(string path)
    {
        if (LocalPaths.IsLink(path)) throw new IOException($"{path} ist eine Verknüpfung: nicht gelesen.");
        if (!File.Exists(path)) return null;
        try
        {
            var bytes = ReadAtMost(path, RedactionLimits.MaxFileBytes)
                        ?? throw new IOException($"{path} ist größer als {RedactionLimits.MaxFileBytes / 1024 / 1024} MB: nicht gelesen. Die Datei bleibt unverändert; bitte prüfen oder umbenennen.");
            var redaction = JsonSerializer.Deserialize<CustomerRedaction>(DecodeText(bytes), RunStore.Json)
                            ?? throw new IOException($"{path} ist leer.");
            Normalize(redaction);
            // Zu lange Texte nicht still kürzen: Beim nächsten Speichern gingen sie verloren.
            if (redaction.LimitProblems() is { Count: > 0 } problems)
                throw new IOException($"{path} überschreitet Grenzen: {string.Join(" ", problems)} Die Datei bleibt unverändert.");
            return redaction;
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

    /// <summary>Von Hand bearbeitete Dateien können null-Listen und leere Einträge enthalten.</summary>
    private static void Normalize(CustomerRedaction r)
    {
        r.Customer ??= "";
        r.Chapters = (r.Chapters ?? []).Where(c => c is not null && !string.IsNullOrWhiteSpace(c.Id)).ToList();
        r.HiddenDevices = (r.HiddenDevices ?? []).Where(d => d is not null).ToList();
        foreach (var d in r.HiddenDevices)
        {
            d.Label ??= "";
            d.Serials = CustomerProfiles.Clean(d.Serials);
            d.Macs = CustomerProfiles.Clean(d.Macs);
            d.Names = CustomerProfiles.Clean(d.Names);
            d.Addresses = CustomerProfiles.Clean(d.Addresses);
        }
        // Ohne ein einziges Merkmal ließe sich der Eintrag nie zuordnen.
        r.HiddenDevices.RemoveAll(d => d.Serials.Count + d.Macs.Count + d.Names.Count + d.Addresses.Count == 0);
        r.Contacts = (r.Contacts ?? []).Where(c => c is not null && !string.IsNullOrWhiteSpace(c.Name)).ToList();
        r.Company = CompanyTemplate.CleanOverride(r.Company);
        // Von Hand eingetragene Werte: unbekannte Entscheidungen fallen weg, unbekannte Prioritäten gelten als die der Regel,
        // doppelte Schlüssel zählen einmal (der erste, wie beim Nachschlagen).
        r.Findings = (r.Findings ?? []).Where(f => f is not null && !string.IsNullOrWhiteSpace(f.Key) && Enum.IsDefined(f.Decision))
            .DistinctBy(f => f.Key, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var f in r.Findings.Where(f => f.Priority is { } p && !Enum.IsDefined(p))) f.Priority = null;
        r.ManualFindings = (r.ManualFindings ?? []).Where(f => f is not null && !string.IsNullOrWhiteSpace(f.Text)).ToList();
        foreach (var m in r.ManualFindings.Where(m => !Enum.IsDefined(m.Priority))) m.Priority = FindingPriority.Medium;
        r.Thresholds ??= new FindingThresholds();
        // Ungültige Schwellen (von Hand eingetragen) gelten als Standard, statt Regeln still abzuschalten.
        r.Thresholds.Sanitize();
    }
}
