namespace ItDoku.Core.Model;

/// <summary>
/// Findet die Läufe eines Kundenprofils wieder. Ein Pfad aus kunde.json gilt erst als Lauf, wenn dort eine run.json mit
/// demselben Kunden und derselben Lauf-ID liegt (ältere Läufe ohne ID: gleiche Startzeit); sonst „fehlt“. Verknüpfungen
/// (Junctions, symbolische Links) und Netzwerkpfade fasst ITDoku hier nie an, auch nicht als Teil des Wegs (siehe
/// <see cref="LocalPaths.IsLocal"/>): kunde.json kann von Hand oder von einem anderen Rechner stammen.
/// </summary>
public static class RunLocator
{
    /// <summary>Wie tief „Automatisch suchen“ unter einem Ablageort sucht: Ort/Lauf oder Ort/Kunde/Lauf.</summary>
    private const int SearchDepth = 2;

    /// <summary>
    /// Vollständiger Pfad des Eintrags. Ein Netzwerkpfad bleibt, wie er ist: GetFullPath löst bei „~“ Kurznamen über das
    /// Dateisystem auf und spräche damit schon die Freigabe an.
    /// </summary>
    public static string FullPath(string customerDirectory, RunEntry entry) =>
        LocalPaths.IsNetworkSyntax(entry.Path) ? entry.Path.Trim() : Trim(Path.GetFullPath(Path.Combine(customerDirectory, entry.Path)));

    /// <summary>Relativ zum Kundenordner, wenn der Lauf darin liegt (bleibt beim Umzug des ganzen Ausgabeordners gültig), sonst vollständig.</summary>
    public static string StoredPath(string customerDirectory, string runDirectory)
    {
        var full = Trim(Path.GetFullPath(runDirectory));
        var root = Trim(Path.GetFullPath(customerDirectory));
        return full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ? Path.GetRelativePath(root, full) : full;
    }

    /// <summary>Liegt in <paramref name="runDirectory"/> genau der Lauf dieses Eintrags?</summary>
    public static bool Matches(string runDirectory, string customer, RunEntry entry) =>
        Read(runDirectory, customer) is { } info && Same(entry, info.RunId, info.Started);

    /// <summary>Eintrag für einen Laufordner dieses Kunden; null, wenn dort kein Lauf des Kunden liegt.</summary>
    public static RunEntry? EntryFor(string customerDirectory, string customer, string runDirectory) =>
        Read(runDirectory, customer) is { } info ? new RunEntry(info.RunId, info.Started, StoredPath(customerDirectory, runDirectory)) : null;

    /// <summary>
    /// Liste des Profils plus Laufordner direkt im Kundenordner, die noch fehlen (z. B. Läufe von vor dem Kundenprofil),
    /// jüngster zuerst. Nichts wird entfernt.
    /// </summary>
    public static List<RunEntry> WithFolderRuns(IEnumerable<RunEntry> runs, string customerDirectory, string customer)
    {
        var list = runs.ToList();
        foreach (var dir in Children(customerDirectory))
        {
            // Abgebrochen vor dem Auslesen (nur run.json, keine Rohdaten): taugt nicht als Lauf und ließe sich aus der Liste nicht entfernen.
            if (HasRawData(dir) && EntryFor(customerDirectory, customer, dir) is { } found && !list.Any(e => Same(e, found.RunId, found.Started)))
                list.Add(found);
        }
        return list.OrderByDescending(e => e.Started).ToList();
    }

    /// <summary>Sucht einen verschobenen Lauf im Kundenordner und in den Ablageorten; liefert den Ordner oder null.</summary>
    public static string? Search(string customerDirectory, string customer, RunEntry entry, IEnumerable<string> locations)
    {
        foreach (var root in new[] { customerDirectory }.Concat(locations).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (Search(root, customer, entry, SearchDepth) is { } hit) return hit;
        }
        return null;
    }

    private static string? Search(string dir, string customer, RunEntry entry, int depth)
    {
        if (Matches(dir, customer, entry)) return dir;
        if (depth == 0) return null;
        foreach (var child in Children(dir))
        {
            if (Search(child, customer, entry, depth - 1) is { } hit) return hit;
        }
        return null;
    }

    /// <summary>Gleicher Lauf: gleiche ID; ohne ID auf einer Seite (ältere Läufe) gleiche Startzeit.</summary>
    public static bool Same(RunEntry entry, Guid? runId, DateTimeOffset started) =>
        entry.RunId is { } id && runId is { } other ? id == other : entry.Started == started;

    private static RunInfo? Read(string runDirectory, string customer)
    {
        try
        {
            if (!LocalPaths.IsLocal(runDirectory)) return null;
            var dir = new DirectoryInfo(runDirectory);
            if (!dir.Exists || (dir.Attributes & FileAttributes.ReparsePoint) != 0) return null;
            var info = RunInfo.Read(dir.FullName);
            return info?.Customer is not null && string.Equals(info.Customer.Trim(), customer.Trim(), StringComparison.OrdinalIgnoreCase) ? info : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static IEnumerable<string> Children(string dir)
    {
        try
        {
            if (!LocalPaths.IsLocal(dir) || !Directory.Exists(dir)) return [];
            return new DirectoryInfo(dir).EnumerateDirectories("*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })
                .Select(d => d.FullName).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return [];
        }
    }

    /// <summary>Hat Rohdaten (wurde ausgelesen); nur solche Ordner im Kundenordner nimmt <see cref="WithFolderRuns"/> von selbst auf.</summary>
    public static bool HasRawData(string dir)
    {
        try
        {
            var raw = Path.Combine(dir, "raw");
            // raw selbst als Verknüpfung: Aufzählen folgte ihr (AttributesToSkip gilt nur für Einträge darin).
            return Directory.Exists(raw) && !LocalPaths.IsLink(raw) && Directory.EnumerateFiles(raw, "*.json", new EnumerationOptions
            {
                RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
            }).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string Trim(string path) => Path.TrimEndingDirectorySeparator(path);
}
