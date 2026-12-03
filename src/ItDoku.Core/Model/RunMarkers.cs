using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Vermerk einer bis zum Ende gelaufenen Gerätesuche (suche.json). Nur damit weiß ein späterer Laufvergleich, dass ein Gerät
/// in diesen Bereichen gesucht und nicht gefunden wurde; ohne Vermerk (keine Suche, abgebrochen, alter Laufordner) gilt
/// nichts als „nicht mehr gefunden“.
/// </summary>
public sealed record SearchRecord(IReadOnlyList<string> Ranges, IReadOnlyList<string> Exclusions, DateTimeOffset Finished)
{
    public const string FileName = "suche.json";

    public static SearchRecord? Read(string runDirectory) =>
        RunMarkers.ReadJson<SearchRecord>(runDirectory, FileName) is { Ranges: not null } r ? r with { Exclusions = r.Exclusions ?? [] } : null;
}

/// <summary>Im Assistenten abgewählte Adressen (abgewaehlt.json): gefunden, aber bewusst nicht gelesen.</summary>
public static class DeselectedTargets
{
    public const string FileName = "abgewaehlt.json";

    public static IReadOnlyList<string> Read(string runDirectory) =>
        RunMarkers.ReadJson<List<string?>>(runDirectory, FileName)?.OfType<string>().ToList() ?? [];
}

/// <summary>
/// Abschnitts- und Listennamen der Firewall-Leser, an denen der Laufvergleich eine halb gelesene Regelliste erkennt
/// (Meldungen „Regeln lesen: …“ bzw. „Regeln: mehr als … Einträge“). Eine Stelle für Leser und Vergleich.
/// </summary>
public static class FirewallSections
{
    public const string Rules = "Regeln lesen";
    public const string RulesList = "Regeln";
}

internal static class RunMarkers
{
    internal static T? ReadJson<T>(string runDirectory, string fileName) where T : class
    {
        var path = Path.Combine(runDirectory, fileName);
        // Eine Verknüpfung kann auf eine Freigabe zeigen: Schon das Lesen wäre eine Anmeldung dort.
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
