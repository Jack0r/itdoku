using System.Text.Json;

namespace ItDoku.Core;

/// <summary>
/// Ein Eintrag im Audit-Log: welche Abfrage gegen welches Ziel lief und mit welchem Ausgang.
/// Enthält nie Kennwörter. Dient dem Kunden als Nachweis, dass nur gelesen wurde.
/// </summary>
public sealed record AuditEntry(
    DateTimeOffset Time,
    string Target,
    string Transport,
    string Operation,
    string Outcome,
    string? Detail = null);

public interface IAuditSink
{
    void Record(AuditEntry entry);
}

public static class AuditExtensions
{
    public static void Record(this IAuditSink sink, string target, string transport, string operation, string outcome, string? detail = null) =>
        sink.Record(new AuditEntry(DateTimeOffset.Now, target, transport, operation, outcome, detail));
}

/// <summary>Schreibt das Audit-Log als JSON Lines (eine Zeile je Eintrag), threadsicher.</summary>
public sealed class JsonlAuditSink : IAuditSink, IDisposable
{
    private readonly StreamWriter _writer;
    private readonly Lock _lock = new();
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = false };

    public JsonlAuditSink(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _writer = new StreamWriter(path, append: true) { AutoFlush = true };
    }

    public void Record(AuditEntry entry)
    {
        var line = JsonSerializer.Serialize(entry, Options);
        lock (_lock) _writer.WriteLine(line);
    }

    public void Dispose() => _writer.Dispose();
}

public sealed class MemoryAuditSink : IAuditSink
{
    private readonly Lock _lock = new();
    private readonly List<AuditEntry> _entries = [];

    public IReadOnlyList<AuditEntry> Entries
    {
        get { lock (_lock) return _entries.ToArray(); }
    }

    public void Record(AuditEntry entry)
    {
        lock (_lock) _entries.Add(entry);
    }
}

/// <summary>Leitet Einträge an mehrere Ziele weiter (z. B. Datei und Oberfläche).</summary>
public sealed class CompositeAuditSink(params IAuditSink[] sinks) : IAuditSink
{
    public void Record(AuditEntry entry)
    {
        foreach (var s in sinks) s.Record(entry);
    }
}
