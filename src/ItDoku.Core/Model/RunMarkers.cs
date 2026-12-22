using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Record of a device discovery that ran to completion (discovery.json). Only with it does a later run comparison know that a
/// device was searched for in these ranges and not found; without a record (no discovery, canceled, old run folder) nothing
/// counts as "no longer found".
/// </summary>
public sealed record SearchRecord(IReadOnlyList<string> Ranges, IReadOnlyList<string> Exclusions, DateTimeOffset Finished)
{
    public const string FileName = "discovery.json";

    public static SearchRecord? Read(string runDirectory) =>
        RunMarkers.ReadJson<SearchRecord>(runDirectory, FileName) is { Ranges: not null } r ? r with { Exclusions = r.Exclusions ?? [] } : null;
}

/// <summary>Addresses deselected in the wizard (deselected.json): found, but deliberately not read.</summary>
public static class DeselectedTargets
{
    public const string FileName = "deselected.json";

    public static IReadOnlyList<string> Read(string runDirectory) =>
        RunMarkers.ReadJson<List<string?>>(runDirectory, FileName)?.OfType<string>().ToList() ?? [];
}

/// <summary>
/// Section and list names of the firewall readers by which the run comparison recognizes a half-read rule list (messages
/// "Reading rules: …" or "Rules: more than … entries"). One place for readers and comparison.
/// </summary>
public static class FirewallSections
{
    public static string Rules => Tr("Read rules");
    public static string RulesList => Tr("Rules");
}

internal static class RunMarkers
{
    internal static T? ReadJson<T>(string runDirectory, string fileName) where T : class
    {
        var path = Path.Combine(runDirectory, fileName);
        // A link can point to a share: merely reading would be a logon there.
        if (LocalPaths.IsLink(path) || !File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<T>(File.ReadAllText(path), RunStore.Json);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }
}
