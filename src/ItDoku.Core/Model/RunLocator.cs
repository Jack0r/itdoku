namespace ItDoku.Core.Model;

/// <summary>
/// Finds the runs of a customer profile again. A path from customer.json only counts as a run if there is a run.json there with
/// the same customer and the same run ID (older runs without ID: same start time); otherwise "missing". ITDoku never touches
/// links (junctions, symbolic links) or network paths here, not even as part of the way (see <see cref="LocalPaths.IsLocal"/>):
/// customer.json may have been written by hand or come from another computer.
/// </summary>
public static class RunLocator
{
    /// <summary>How deep "Search automatically" searches below a storage location: location/run or
    /// location/customer/run.</summary>
    private const int SearchDepth = 2;

    /// <summary>
    /// Full path of the entry. A network path stays as it is: GetFullPath resolves short names for "~" via the file system and
    /// would thereby already contact the share.
    /// </summary>
    public static string FullPath(string customerDirectory, RunEntry entry) =>
        LocalPaths.IsNetworkSyntax(entry.Path) ? entry.Path.Trim() : Trim(Path.GetFullPath(Path.Combine(customerDirectory, entry.Path)));

    /// <summary>Relative to the customer folder if the run is inside it (stays valid when the whole output folder is moved),
    /// otherwise full.</summary>
    public static string StoredPath(string customerDirectory, string runDirectory)
    {
        var full = Trim(Path.GetFullPath(runDirectory));
        var root = Trim(Path.GetFullPath(customerDirectory));
        return full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ? Path.GetRelativePath(root, full) : full;
    }

    /// <summary>Does <paramref name="runDirectory"/> contain exactly the run of this entry?</summary>
    public static bool Matches(string runDirectory, string customer, RunEntry entry) =>
        Read(runDirectory, customer) is { } info && Same(entry, info.RunId, info.Started);

    /// <summary>Entry for a run folder of this customer; null if there is no run of the customer there.</summary>
    public static RunEntry? EntryFor(string customerDirectory, string customer, string runDirectory) =>
        Read(runDirectory, customer) is { } info ? new RunEntry(info.RunId, info.Started, StoredPath(customerDirectory, runDirectory)) : null;

    /// <summary>
    /// The profile's list plus run folders directly in the customer folder that are still missing (e.g. runs from before the
    /// customer profile), newest first. Nothing is removed.
    /// </summary>
    public static List<RunEntry> WithFolderRuns(IEnumerable<RunEntry> runs, string customerDirectory, string customer)
    {
        var list = runs.ToList();
        foreach (var dir in Children(customerDirectory))
        {
            // Canceled before reading (only run.json, no raw data): no good as a run and could not be removed from the list.
            if (HasRawData(dir) && EntryFor(customerDirectory, customer, dir) is { } found && !list.Any(e => Same(e, found.RunId, found.Started)))
                list.Add(found);
        }
        return list.OrderByDescending(e => e.Started).ToList();
    }

    /// <summary>Searches for a moved run in the customer folder and in the storage locations; returns the folder or
    /// null.</summary>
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

    /// <summary>Same run: same ID; without an ID on one side (older runs) same start time.</summary>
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

    /// <summary>Has raw data (was read); <see cref="WithFolderRuns"/> only adds such folders in the customer folder on its
    /// own.</summary>
    public static bool HasRawData(string dir)
    {
        try
        {
            var raw = Path.Combine(dir, "raw");
            // raw itself as a link: enumeration would follow it (AttributesToSkip only applies to entries inside it).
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
