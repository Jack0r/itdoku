using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

/// <summary>
/// Storage of a run: &lt;Output&gt;/&lt;Customer&gt;/&lt;Date_Time&gt;/ with raw/, audit.jsonl, run.log, targets.json.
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

    /// <summary>Folder of the customer with its run folders; the saved host keys and certificates are there too.</summary>
    public static string CustomerDirectory(string outputRoot, string customer) => Path.Combine(outputRoot, SafeName(customer));

    public static RunStore Create(string outputRoot, string customer, DateTimeOffset start)
    {
        var customerDir = CustomerDirectory(outputRoot, customer);
        // As when reading the customer profile: a customer folder that is a link can point to a share, and raw data, log and
        // saved keys would end up there.
        if (LocalPaths.IsLink(customerDir)) throw new IOException(Tr($"{customerDir} is a link: no run is stored there."));
        var dir = Path.Combine(customerDir, start.ToString("yyyy-MM-dd_HHmmss"));
        // Two runs in the same second must not overwrite each other.
        var candidate = dir;
        for (var i = 2; System.IO.Directory.Exists(candidate); i++) candidate = $"{dir}_{i}";
        // Check only after creating: this way a junction that someone places under the name between Exists and creation is
        // noticed.
        AtomicFile.CreateDirectory(candidate);
        return new RunStore(candidate);
    }

    public static RunStore Open(string runDirectory) => new(runDirectory);

    public void Log(RunEvent e)
    {
        // Targets and messages can come from foreign data: line breaks would fake log lines.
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
    /// Folder per target: name and address, so that two addresses with the same DNS name do not overwrite each other.
    /// </summary>
    public static string RawFolderName(CollectorOutput output) =>
        output.HostName is { Length: > 0 } host && !string.Equals(host, output.Target, StringComparison.OrdinalIgnoreCase)
            ? $"{SafeName(host)}_{SafeName(output.Target)}"
            : SafeName(output.Target);

    public IReadOnlyList<CollectorOutput> ReadAllRaw() => ReadRaw(Directory);

    /// <summary>
    /// Reads the raw data of a run without opening its log (the run may still be open). A damaged file does not prevent the
    /// report but appears as a failed query.
    /// </summary>
    /// <summary>Start of the message for an unreadable raw file; its "target" is then only the folder name.</summary>
    public static string UnreadableRaw => Tr("Raw data not readable");

    public static IReadOnlyList<CollectorOutput> ReadRaw(string runDirectory)
    {
        var raw = Path.Combine(runDirectory, "raw");
        // The folder itself as a link would be followed during enumeration (only entries inside it are skipped).
        if (LocalPaths.IsLink(raw) || !System.IO.Directory.Exists(raw)) return [];
        // Do not follow links (junctions, symbolic links): raw data is only in the run folder itself.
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
            var o = JsonSerializer.Deserialize<CollectorOutput>(File.ReadAllText(file), Json) ?? throw new JsonException(Tr("empty file"));
            // "null" in required fields survives deserialization; later every report would fail on it.
            if (o.Collector is null || o.Target is null || o.Data is null || o.Warnings is null || o.Errors is null)
                throw new JsonException(Tr("Required field is null"));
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
    /// Devices of the run (targets.json). If the file is missing or not readable (old or damaged run folder), the list is
    /// empty: the document is still produced, just without a device list.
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

    /// <summary>File name without path separators and special characters (targets come from foreign data).</summary>
    public static string SafeName(string value)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(value.Length);
        foreach (var c in value.Trim())
            sb.Append(invalid.Contains(c) || (c == '.' && sb.Length == 0) ? '_' : c);
        var s = sb.ToString().Trim('.', ' ');
        s = s.Length == 0 ? "_" : s.Length > 80 ? s[..80].TrimEnd('.', ' ') : s;
        // Device names such as "CON" or "NUL" are reserved as file names on Windows.
        var stem = s.Split('.')[0];
        return ReservedNames.Contains(stem) ? "_" + s : s;
    }

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        // Windows also treats superscript digits and the console devices as reserved.
        "COM\u00B9", "COM\u00B2", "COM\u00B3", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3", "CONIN$", "CONOUT$",
    };

    public void Dispose() => _log.Dispose();
}

/// <summary>Key data of a run (run.json), so that a later report does not have to guess customer and date from folder
/// names.</summary>
/// <param name="RunId">Identifier of the run by which the customer profile recognizes a moved run folder; missing in older
/// runs.</param>
public sealed record RunInfo(string Customer, DateTimeOffset Started, Guid? RunId = null, Language? Language = null)
{
    /// <summary>
    /// The raw data contain texts in the language of the run; otherwise nearly every state would appear as changed. A run
    /// without a language (file written by hand) is not held back.
    /// </summary>
    public bool ComparableWith(RunInfo other) => Language is null || other.Language is null || Language == other.Language;

    /// <summary>
    /// Everything written for a run is in the language of the run: the raw data already contain texts in it (states, warnings,
    /// names of the query steps), and a document with two languages would be of no use. The user interface keeps its own.
    /// </summary>
    public static IDisposable UseLanguage(string runDirectory) => Texts.Use(Read(runDirectory)?.Language ?? Texts.Current);

    public static RunInfo? Read(string runDirectory)
    {
        var path = Path.Combine(runDirectory, "run.json");
        // A run.json that is a link can point to a share: reading would be a logon there.
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<RunInfo>(File.ReadAllText(path), RunStore.Json);
        }
        // Locked or unreadable neighbouring folders must not abort the selection of earlier runs.
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }
}
