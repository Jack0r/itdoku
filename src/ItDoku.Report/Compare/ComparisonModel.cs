namespace ItDoku.Report.Compare;

/// <summary>Areas of the run comparison, in the order of the report.</summary>
public enum CompareArea { Devices, ActiveDirectory, Firewall, Config }

/// <summary>
/// Kind of a change. <see cref="NotComparable"/> stands for everything that was not (completely) read in one of the runs:
/// it must never appear as "removed", otherwise the report would announce vanished devices or accounts that were merely not
/// queried.
/// </summary>
public enum ChangeKind { Added, Removed, Changed, Moved, NotComparable, FirstRead }

/// <summary>
/// A change between two runs.
/// </summary>
/// <param name="Group">Device, domain or firewall the change belongs to (heading in the report).</param>
/// <param name="Topic">Sub-area, e.g. "Group policies"; empty if the area has no subdivision.</param>
/// <param name="Item">Affected entry (rule, account, device).</param>
/// <param name="Field">Changed detail; null for new or removed entries.</param>
/// <param name="Note">Addition, e.g. by what a device was recognized again or why it could not be compared.</param>
public sealed record Change(CompareArea Area, string Group, string Topic, ChangeKind Kind, string Item,
    string? Field = null, string? Before = null, string? After = null, string? Note = null);

/// <summary>Changed lines of a redacted device configuration.</summary>
/// <param name="Lines">Only the changed lines, at most <see cref="ConfigDiff.MaxLines"/>.</param>
/// <param name="Total">Number of all changed lines (greater than Lines.Count if truncated).</param>
/// <param name="Unordered">Too many differences for the line comparison: only which lines are missing or were added, not
/// where.</param>
public sealed record ConfigChange(string Device, IReadOnlyList<DiffLine> Lines, int Total, bool Unordered = false);

/// <summary>A changed line: Removed with the line number in the old text, otherwise in the new one.</summary>
public sealed record DiffLine(bool Removed, int Number, string Text);

/// <summary>Key data of a run for the report.</summary>
/// <param name="Ranges">Search ranges from project.json; null if the run has no project.json.</param>
public sealed record RunSide(string Folder, string Customer, DateTimeOffset Started, IReadOnlyList<string>? Ranges, IReadOnlyList<string>? Exclusions);

/// <summary>Result of comparing two runs (pure data, without formatting).</summary>
public sealed class RunComparison
{
    public required RunSide Old { get; init; }
    public required RunSide New { get; init; }
    public List<Change> Changes { get; } = [];
    public List<ConfigChange> Configs { get; } = [];
    /// <summary>Areas that were read in at least one of the runs (for "no changes" instead of "not read").</summary>
    public HashSet<CompareArea> AreasRead { get; } = [];
    /// <summary>Areas the report leaves out because their chapter is hidden in the document edits (see <see
    /// cref="Omit"/>).</summary>
    public List<CompareArea> OmittedAreas { get; } = [];

    /// <summary>Leave out an area entirely: changes, configurations and counters; only the note remains.</summary>
    public void Omit(CompareArea area)
    {
        if (OmittedAreas.Contains(area)) return;
        OmittedAreas.Add(area);
        Changes.RemoveAll(c => c.Area == area);
        if (area == CompareArea.Config) Configs.Clear();
        AreasRead.Remove(area);
    }

    /// <summary>Number of actual changes (without "not comparable" and "first recorded").</summary>
    public int ChangeCount => Changes.Count(c => c.Kind is not (ChangeKind.NotComparable or ChangeKind.FirstRead)) + Configs.Count;

    public int FirstReadCount => Changes.Count(c => c.Kind == ChangeKind.FirstRead);

    public int NotComparableCount => Changes.Count(c => c.Kind == ChangeKind.NotComparable);

    /// <summary>Short version for UI and CLI, e.g. "1 change, 2 not comparable".</summary>
    public string SummaryText =>
        Tr($"{ChangeCount} {(ChangeCount == 1 ? Tr("change") : Tr("changes"))}, "
           + $"{(FirstReadCount > 0 ? Tr($"{FirstReadCount} first recorded, ") : "")}{NotComparableCount} not comparable{(OmittedAreas.Count > 0 ? Tr($", {OmittedAreas.Count} {(OmittedAreas.Count == 1 ? Tr("area") : Tr("areas"))} hidden by document edits") : "")}");
}
