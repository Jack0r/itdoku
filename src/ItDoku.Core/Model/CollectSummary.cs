namespace ItDoku.Core.Model;

/// <summary>Counting of a run's results, uniform for user interface, command line and document.</summary>
public static class CollectSummary
{
    /// <summary>
    /// "x complete, y with notes, z failed, w skipped"; targets documented elsewhere (e.g. ESXi hosts via their vCenter) only
    /// if there are any, and not as a failure.
    /// </summary>
    public static string Text(IReadOnlyCollection<CollectorOutput> outputs)
    {
        var covered = outputs.Count(o => o.Status == CollectStatus.Covered);
        return Tr($"{outputs.Count(o => o.Status == CollectStatus.Ok)} complete, "
                  + $"{outputs.Count(o => o.Status == CollectStatus.Partial)} with notes, "
                  + $"{outputs.Count(o => o.Status == CollectStatus.Failed)} failed, "
                  + $"{outputs.Count(o => o.Status == CollectStatus.Skipped)} skipped{(covered > 0 ? Tr($", {covered} documented elsewhere.") : ".")}");
    }

    public static string StatusText(CollectStatus status) => status switch
    {
        CollectStatus.Ok => Tr("complete"),
        CollectStatus.Partial => Tr("with notes"),
        CollectStatus.Failed => Tr("failed"),
        CollectStatus.Covered => Tr("documented elsewhere"),
        _ => Tr("skipped"),
    };
}
