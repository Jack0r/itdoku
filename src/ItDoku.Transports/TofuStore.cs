using System.Collections.Concurrent;
using System.Text.Json;

namespace ItDoku.Transports;

/// <summary>
/// Fingerabdrücke nach "Trust on first use" je Kunde (SSH-Host-Schlüssel, TLS-Zertifikate): Der erste Kontakt wird
/// gespeichert, ein später abweichender Fingerabdruck führt zum Abbruch (möglicher Mittelsmann).
/// Liegt im Kundenordner neben den Laufordnern, nicht im Benutzerprofil.
/// </summary>
/// <remarks>
/// Ein Fingerabdruck je Eintrag: Ein anderer Typ (z. B. anderer Schlüsseltyp) gilt als Abweichung, sonst könnte ein
/// Mittelsmann mit einem anderen Typ als „neu“ durchgehen. Eine unlesbare Datei bricht ab, statt still ohne die
/// gespeicherten Einträge weiterzumachen.
/// </remarks>
public abstract class TofuStore
{
    private readonly string? _path;
    private readonly ConcurrentDictionary<string, string> _entries;
    /// <summary>Einträge, die schon vor diesem Lauf gespeichert waren (nur diese gelten als bestätigt).</summary>
    private readonly HashSet<string> _before;
    /// <summary>In diesem Lauf neu gespeicherte oder ersetzte Einträge: Nur diese schreibt der Lauf in die Datei.</summary>
    private readonly ConcurrentDictionary<string, string> _written = new();
    private readonly Lock _lock = new();

    protected TofuStore(string? path)
    {
        _path = path;
        _entries = new(Read(path));
        _before = [.. _entries.Keys];
    }

    /// <summary>
    /// Ob der Eintrag schon vor diesem Lauf bekannt war. Ein im Lauf eben erst gespeicherter (erster Kontakt,
    /// z. B. beim vorigen Profil) zählt nicht: Er ist nicht bestätigt.
    /// </summary>
    public bool KnownBeforeRun(string key) => _before.Contains(key);

    /// <returns>true, wenn der Fingerabdruck bekannt oder neu ist; false bei Abweichung.</returns>
    public bool Verify(string key, string fingerprint)
    {
        var added = false;
        var stored = _entries.GetOrAdd(key, _ =>
        {
            added = true;
            return fingerprint;
        });
        if (stored != fingerprint) return false;
        // Nur neue Einträge schreiben: Bei vielen parallelen Verbindungen sonst bei jeder Verbindung die ganze Datei.
        if (added) Persist(key, fingerprint, previous: null);
        return true;
    }

    /// <summary>Gespeicherten Fingerabdruck ersetzen (nur nach einer echten Prüfung, z. B. gültiger Zertifikatskette).</summary>
    /// <returns>Der bisherige Fingerabdruck oder null.</returns>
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
    /// Eintrag in die Datei schreiben. Scheitert das (z. B. Datei gesperrt), wird er auch im Speicher zurückgenommen und
    /// der Fehler weitergegeben: Sonst gälte er in diesem Lauf als bekannt, ohne gespeichert zu sein, und der nächste
    /// Lauf vertraute dem Gerät erneut beim ersten Kontakt.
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

    /// <summary>Gespeicherter Fingerabdruck (für Meldungen bei Abweichung).</summary>
    public string? Stored(string key) => _entries.TryGetValue(key, out var value) ? value : null;

    /// <summary>
    /// Die Datei frisch lesen und nur die Einträge dieses Laufs darüberlegen: Ein zweiter Lauf für denselben Kunden (Oberfläche
    /// und Befehlszeile) verliert so keine Einträge des anderen, und ein während des Laufs vergessener Eintrag kommt nur
    /// zurück, wenn dieser Lauf das Gerät danach selbst neu gespeichert hat.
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

    /// <summary>Alle Einträge einer Datei, sortiert (für „Vergessen“ in Oberfläche und CLI); leer, wenn es die Datei nicht gibt.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> ReadEntries(string path) =>
        [.. Read(path).OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase)];

    /// <summary>
    /// Einträge aus der Datei löschen: Beim nächsten Kontakt gilt das Gerät wieder als neu. Nur außerhalb eines Laufs
    /// aufrufen (ein laufender Lauf hält seine Einträge im Speicher und schriebe sie zurück).
    /// </summary>
    /// <returns>Zahl der gelöschten Einträge.</returns>
    public static int Forget(string path, IEnumerable<string> keys)
    {
        var entries = Read(path);
        var removed = keys.Count(entries.Remove);
        if (removed > 0) Write(path, entries);
        return removed;
    }

    /// <remarks>
    /// Eine beschädigte Datei bricht ab (als IOException, die Oberfläche und Befehlszeile als Fehler melden), statt still
    /// ohne die gespeicherten Einträge weiterzumachen; auch „null“ wäre sonst eine leere Liste und alle Geräte wieder neu.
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
            throw new InvalidDataException($"{path} ist beschädigt ({ex.Message}). Datei prüfen oder löschen; gelöscht gelten alle Geräte wieder als neu.", ex);
        }
        return entries ?? throw new InvalidDataException($"{path} ist beschädigt (keine Einträge). Datei prüfen oder löschen; gelöscht gelten alle Geräte wieder als neu.");
    }

    private static void Write(string path, IEnumerable<KeyValuePair<string, string>> entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        // Erst vollständig schreiben, dann ersetzen: Ein Abbruch mittendrin hinterlässt keine halbe Datei. Eigener Name je
        // Schreibvorgang, damit zwei Läufe nicht dieselbe Zwischendatei benutzen.
        var temp = $"{path}.{Guid.NewGuid():N}.neu";
        File.WriteAllText(temp, JsonSerializer.Serialize(entries.ToDictionary(), new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, path, overwrite: true);
    }
}
