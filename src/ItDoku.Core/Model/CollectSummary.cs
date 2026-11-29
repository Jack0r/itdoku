namespace ItDoku.Core.Model;

/// <summary>Zählung der Ergebnisse eines Laufs, einheitlich für Oberfläche, Befehlszeile und Dokument.</summary>
public static class CollectSummary
{
    /// <summary>
    /// „x vollständig, y mit Hinweisen, z fehlgeschlagen, w übersprungen“; anderweitig dokumentierte Ziele
    /// (z. B. ESXi-Hosts über ihr vCenter) nur, wenn es welche gibt, und nicht als Misserfolg.
    /// </summary>
    public static string Text(IReadOnlyCollection<CollectorOutput> outputs)
    {
        var covered = outputs.Count(o => o.Status == CollectStatus.Covered);
        return $"{outputs.Count(o => o.Status == CollectStatus.Ok)} vollständig, " +
               $"{outputs.Count(o => o.Status == CollectStatus.Partial)} mit Hinweisen, " +
               $"{outputs.Count(o => o.Status == CollectStatus.Failed)} fehlgeschlagen, " +
               $"{outputs.Count(o => o.Status == CollectStatus.Skipped)} übersprungen" +
               (covered > 0 ? $", {covered} anderweitig dokumentiert." : ".");
    }

    public static string StatusText(CollectStatus status) => status switch
    {
        CollectStatus.Ok => "vollständig",
        CollectStatus.Partial => "mit Hinweisen",
        CollectStatus.Failed => "fehlgeschlagen",
        CollectStatus.Covered => "anderweitig dokumentiert",
        _ => "übersprungen",
    };
}
