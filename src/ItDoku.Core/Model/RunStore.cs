using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

/// <summary>
/// Ablage eines Laufs: &lt;Ausgabe&gt;/&lt;Kunde&gt;/&lt;Datum_Uhrzeit&gt;/ mit raw/, audit.jsonl, run.log, targets.json.
/// </summary>
public sealed class RunStore : IDisposable
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly StreamWriter _log;
    private readonly Lock _lock = new();

    public string Directory { get; }
    public string RawDirectory => Path.Combine(Directory, "raw");
    public string AuditPath => Path.Combine(Directory, "audit.jsonl");

    private RunStore(string directory)
    {
        Directory = directory;
        System.IO.Directory.CreateDirectory(RawDirectory);
        _log = new StreamWriter(Path.Combine(directory, "run.log"), append: true, Encoding.UTF8) { AutoFlush = true };
    }

    /// <summary>Ordner des Kunden mit seinen Laufordnern; dort liegen auch die gespeicherten Host-Schlüssel und Zertifikate.</summary>
    public static string CustomerDirectory(string outputRoot, string customer) => Path.Combine(outputRoot, SafeName(customer));

    public static RunStore Create(string outputRoot, string customer, DateTimeOffset start)
    {
        var customerDir = CustomerDirectory(outputRoot, customer);
        // Wie beim Lesen des Kundenprofils: Ein Kundenordner als Verknüpfung kann auf eine Freigabe zeigen, und Rohdaten,
        // Protokoll und gespeicherte Schlüssel landeten dort.
        if (LocalPaths.IsLink(customerDir)) throw new IOException($"{customerDir} ist eine Verknüpfung: dort wird kein Lauf abgelegt.");
        var dir = Path.Combine(customerDir, start.ToString("yyyy-MM-dd_HHmmss"));
        // Zwei Läufe in derselben Sekunde dürfen sich nicht gegenseitig überschreiben.
        var candidate = dir;
        for (var i = 2; System.IO.Directory.Exists(candidate); i++) candidate = $"{dir}_{i}";
        // Erst nach dem Anlegen prüfen: Eine Junction, die jemand zwischen Exists und Anlegen unter den Namen legt, fällt so auf.
        AtomicFile.CreateDirectory(candidate);
        return new RunStore(candidate);
    }

    public static RunStore Open(string runDirectory) => new(runDirectory);

    public void Log(RunEvent e)
    {
        // Ziele und Meldungen können aus fremden Daten stammen: Zeilenumbrüche würden Protokollzeilen vortäuschen.
        var line = new string(e.Format().Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        lock (_lock) _log.WriteLine($"{e.Level,-7} {line}");
    }

    public string WriteRaw(CollectorOutput output)
    {
        var dir = Path.Combine(RawDirectory, RawFolderName(output));
        System.IO.Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, SafeName(output.Collector) + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(output, Json), Encoding.UTF8);
        return path;
    }

    /// <summary>
    /// Ordner je Ziel: Name und Adresse, damit zwei Adressen mit gleichem DNS-Namen
    /// sich nicht gegenseitig überschreiben.
    /// </summary>
    public static string RawFolderName(CollectorOutput output) =>
        output.HostName is { Length: > 0 } host && !string.Equals(host, output.Target, StringComparison.OrdinalIgnoreCase)
            ? $"{SafeName(host)}_{SafeName(output.Target)}"
            : SafeName(output.Target);

    public IReadOnlyList<CollectorOutput> ReadAllRaw() => ReadRaw(Directory);

    /// <summary>
    /// Liest die Rohdaten eines Laufs, ohne dessen Log zu öffnen (der Lauf kann noch offen sein).
    /// Eine beschädigte Datei verhindert den Bericht nicht, sondern erscheint als fehlgeschlagene Abfrage.
    /// </summary>
    /// <summary>Anfang der Meldung zu einer unlesbaren Rohdatei; ihr „Ziel“ ist dann nur der Ordnername.</summary>
    public const string UnreadableRaw = "Rohdaten nicht lesbar";

    public static IReadOnlyList<CollectorOutput> ReadRaw(string runDirectory)
    {
        var raw = Path.Combine(runDirectory, "raw");
        // Der Ordner selbst als Verknüpfung würde beim Aufzählen verfolgt (übersprungen werden nur Einträge darin).
        if (LocalPaths.IsLink(raw) || !System.IO.Directory.Exists(raw)) return [];
        // Verknüpfungen (Junctions, symbolische Links) nicht verfolgen: Rohdaten liegen nur im Laufordner selbst.
        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
        return System.IO.Directory.EnumerateFiles(raw, "*.json", options)
            .Order(StringComparer.OrdinalIgnoreCase)
            .Select(f => ReadOne(raw, f))
            .ToArray();
    }

    private static CollectorOutput ReadOne(string rawRoot, string file)
    {
        try
        {
            var o = JsonSerializer.Deserialize<CollectorOutput>(File.ReadAllText(file), Json) ?? throw new JsonException("leere Datei");
            // „null“ in Pflichtfeldern übersteht das Einlesen; später griffe jeder Bericht ins Leere.
            if (o.Collector is null || o.Target is null || o.Data is null || o.Warnings is null || o.Errors is null)
                throw new JsonException("Pflichtfeld ist null");
            return o;
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException)
        {
            return new CollectorOutput
            {
                Collector = Path.GetFileNameWithoutExtension(file),
                Target = Path.GetRelativePath(rawRoot, Path.GetDirectoryName(file)!),
                Status = CollectStatus.Failed,
                Errors = { $"{UnreadableRaw} ({Path.GetRelativePath(rawRoot, file)}): {ex.Message}" },
            };
        }
    }

    /// <summary>
    /// Geräte des Laufs (targets.json). Fehlt die Datei oder ist sie nicht lesbar (alter oder beschädigter Laufordner),
    /// ist die Liste leer: Das Dokument entsteht trotzdem, nur ohne Geräteliste.
    /// </summary>
    public static IReadOnlyList<Target> ReadTargets(string runDirectory)
    {
        var file = Path.Combine(runDirectory, "targets.json");
        if (LocalPaths.IsLink(file) || !File.Exists(file)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<Target>>(File.ReadAllText(file), Json)?.Where(t => t is not null).ToArray() ?? [];
        }
        catch (Exception ex) when (ex is JsonException or IOException or NotSupportedException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    public void WriteJson<T>(string fileName, T value) =>
        File.WriteAllText(Path.Combine(Directory, fileName), JsonSerializer.Serialize(value, Json), Encoding.UTF8);

    /// <summary>Dateiname ohne Pfadtrenner und Sonderzeichen (Ziele kommen aus fremden Daten).</summary>
    public static string SafeName(string value)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(value.Length);
        foreach (var c in value.Trim())
            sb.Append(invalid.Contains(c) || (c == '.' && sb.Length == 0) ? '_' : c);
        var s = sb.ToString().Trim('.', ' ');
        s = s.Length == 0 ? "_" : s.Length > 80 ? s[..80].TrimEnd('.', ' ') : s;
        // Gerätenamen wie "CON" oder "NUL" sind unter Windows als Dateiname reserviert.
        var stem = s.Split('.')[0];
        return ReservedNames.Contains(stem) ? "_" + s : s;
    }

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        // Windows behandelt auch hochgestellte Ziffern und die Konsolen-Geräte als reserviert.
        "COM\u00B9", "COM\u00B2", "COM\u00B3", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3", "CONIN$", "CONOUT$",
    };

    public void Dispose() => _log.Dispose();
}

/// <summary>Eckdaten eines Laufs (run.json), damit ein späterer Bericht Kunde und Datum nicht aus Ordnernamen raten muss.</summary>
/// <param name="RunId">Kennung des Laufs, an der das Kundenprofil einen verschobenen Laufordner wiedererkennt; fehlt bei älteren Läufen.</param>
public sealed record RunInfo(string Customer, DateTimeOffset Started, Guid? RunId = null)
{
    public static RunInfo? Read(string runDirectory)
    {
        var path = Path.Combine(runDirectory, "run.json");
        // Eine run.json als Verknüpfung kann auf eine Freigabe zeigen: Lesen wäre eine Anmeldung dort.
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<RunInfo>(File.ReadAllText(path), RunStore.Json);
        }
        // Gesperrte oder unlesbare Nachbarordner dürfen die Auswahl früherer Läufe nicht abbrechen.
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }
}
