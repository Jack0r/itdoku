using System.Text.Json;

namespace ItDoku.Core;

/// <summary>
/// An entry in the audit log: which query ran against which target and with what result.
/// Never contains passwords. Serves the customer as proof that data was only read.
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

/// <summary>Writes the audit log as JSON Lines (one line per entry), thread-safe.</summary>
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

/// <summary>Forwards entries to several targets (e.g. file and user interface).</summary>
public sealed class CompositeAuditSink(params IAuditSink[] sinks) : IAuditSink
{
    public void Record(AuditEntry entry)
    {
        foreach (var s in sinks) s.Record(entry);
    }
}
