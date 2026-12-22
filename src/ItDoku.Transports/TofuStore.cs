using System.Collections.Concurrent;
using System.Text.Json;

namespace ItDoku.Transports;

/// <summary>
/// Fingerprints by "trust on first use" per customer (SSH host keys, TLS certificates): the first contact is stored, a
/// fingerprint that differs later leads to an abort (possible man in the middle).
/// Lives in the customer folder next to the run folders, not in the user profile.
/// </summary>
/// <remarks>
/// One fingerprint per entry: a different type (e.g. another key type) counts as a mismatch, otherwise a man in the middle
/// could pass as "new" with a different type. An unreadable file aborts instead of silently continuing without the stored
/// entries.
/// </remarks>
public abstract class TofuStore
{
    private readonly string? _path;
    private readonly ConcurrentDictionary<string, string> _entries;
    /// <summary>Entries that were already stored before this run (only these count as confirmed).</summary>
    private readonly HashSet<string> _before;
    /// <summary>Entries newly stored or replaced in this run: only these does the run write to the file.</summary>
    private readonly ConcurrentDictionary<string, string> _written = new();
    private readonly Lock _lock = new();

    protected TofuStore(string? path)
    {
        _path = path;
        _entries = new(Read(path));
        _before = [.. _entries.Keys];
    }

    /// <summary>
    /// Whether the entry was already known before this run. One stored only just now during the run (first contact, e.g. with
    /// the previous profile) does not count: it is not confirmed.
    /// </summary>
    public bool KnownBeforeRun(string key) => _before.Contains(key);

    /// <returns>true if the fingerprint is known or new; false on mismatch.</returns>
    public bool Verify(string key, string fingerprint)
    {
        var added = false;
        var stored = _entries.GetOrAdd(key, _ =>
        {
            added = true;
            return fingerprint;
        });
        if (stored != fingerprint) return false;
        // Write only new entries: otherwise, with many parallel connections, the whole file would be written on every
        // connection.
        if (added) Persist(key, fingerprint, previous: null);
        return true;
    }

    /// <summary>Replace a stored fingerprint (only after a real check, e.g. a valid certificate chain).</summary>
    /// <returns>The previous fingerprint or null.</returns>
    protected string? Replace(string key, string fingerprint)
    {
        string? old = null;
        _entries.AddOrUpdate(key, fingerprint, (_, existing) =>
        {
            old = existing;
            return fingerprint;
        });
        if (old != fingerprint) Persist(key, fingerprint, old);
        return old;
    }

    /// <summary>
    /// Write an entry to the file. If that fails (e.g. file locked), it is also withdrawn in memory and the error is passed on:
    /// otherwise it would count as known in this run without being stored, and the next run would trust the device again on
    /// first contact.
    /// </summary>
    private void Persist(string key, string fingerprint, string? previous)
    {
        _written[key] = fingerprint;
        try
        {
            Save();
        }
        catch
        {
            _written.TryRemove(key, out _);
            if (previous is null) _entries.TryRemove(new KeyValuePair<string, string>(key, fingerprint));
            else _entries.TryUpdate(key, previous, fingerprint);
            throw;
        }
    }

    /// <summary>Stored fingerprint (for messages on mismatch).</summary>
    public string? Stored(string key) => _entries.TryGetValue(key, out var value) ? value : null;

    /// <summary>
    /// Read the file afresh and lay only this run's entries over it: a second run for the same customer (UI and command line)
    /// thus loses no entries of the other, and an entry forgotten during the run only returns if this run stored the device
    /// again itself afterwards.
    /// </summary>
    private void Save()
    {
        if (_path is null) return;
        lock (_lock)
        {
            var current = Read(_path);
            foreach (var (key, value) in _written) current[key] = value;
            Write(_path, current);
        }
    }

    /// <summary>All entries of a file, sorted (for "Forget" in UI and CLI); empty if the file does not exist.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> ReadEntries(string path) =>
        [.. Read(path).OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase)];

    /// <summary>
    /// Delete entries from the file: on the next contact the device counts as new again. Call only outside a run (a running run
    /// holds its entries in memory and would write them back).
    /// </summary>
    /// <returns>Number of deleted entries.</returns>
    public static int Forget(string path, IEnumerable<string> keys)
    {
        var entries = Read(path);
        var removed = keys.Count(entries.Remove);
        if (removed > 0) Write(path, entries);
        return removed;
    }

    /// <remarks>
    /// A damaged file aborts (as IOException, which UI and command line report as an error) instead of silently continuing
    /// without the stored entries; "null" would also otherwise be an empty list and all devices new again.
    /// </remarks>
    private static Dictionary<string, string> Read(string? path)
    {
        if (path is null || !File.Exists(path)) return [];
        Dictionary<string, string>? entries;
        try
        {
            entries = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path));
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(Tr($"{path} is damaged ({ex.Message}). Check or delete the file; if deleted, all devices "
                                              + $"count as new again."), ex);
        }
        return entries ?? throw new InvalidDataException(Tr($"{path} is damaged (no entries). Check or delete the file; if deleted, "
                                                            + $"all devices count as new again."));
    }

    private static void Write(string path, IEnumerable<KeyValuePair<string, string>> entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        // Write completely first, then replace: an abort in the middle leaves no half file. A separate name per write so that
        // two runs do not use the same temporary file.
        var temp = $"{path}.{Guid.NewGuid():N}.new";
        File.WriteAllText(temp, JsonSerializer.Serialize(entries.ToDictionary(), new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, path, overwrite: true);
    }
}
