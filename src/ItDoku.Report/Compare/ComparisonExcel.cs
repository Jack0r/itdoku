using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>
/// Change report as Excel: basis, all changes as one filterable list and the changed configuration lines.
/// From the same <see cref="RunComparison"/> as Word and HTML, so after leaving out hidden devices and chapters.
/// </summary>
public static class ComparisonExcel
{
    private static string Chapter => Tr("Change report");

    public static ExcelWorkbook Build(RunComparison c)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ExcelLayout.ContentsSheet, "History" };
        var sheets = new List<ExcelSheet>();

        // Fixed column types instead of guessed ones: before/after and item mix versions, builds, dates and names; depending
        // on the comparison "17763" would otherwise become a number and "1.10" be shown as 1.1. Only the line number of the
        // configurations is certainly a number.
        void Add(string name, string title, IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string>> rows, int numberColumn = -1)
        {
            var list = rows.Select(r => (IReadOnlyList<string>)r.Select(ExcelLayout.Cell).ToList()).ToList();
            if (list.Count == 0) return;
            var kept = list.Take(ExcelLayout.MaxRows).ToList();
            var kinds = header.Select((_, i) => i == numberColumn ? ExcelColumnKind.Number : ExcelColumnKind.Text).ToList();
            sheets.Add(new ExcelSheet(ExcelLayout.UniqueName(name, used), Chapter, title, header, kept, kinds, list.Count - kept.Count));
        }

        var basis = new List<IReadOnlyList<string>>
        {
            new[] { Tr("Earlier run"), ComparisonReport.RunText(c.Old) },
            new[] { Tr("New run"), ComparisonReport.RunText(c.New) },
            new[] { Tr("Changes"), c.ChangeCount.ToString(Texts.Culture) },
            new[] { Tr("First recorded"), c.FirstReadCount.ToString(Texts.Culture) },
            new[] { Tr("Not comparable"), c.NotComparableCount.ToString(Texts.Culture) },
        };
        basis.Add([Tr("Discovery ranges, earlier"), c.Old.Ranges is null ? Tr("no complete discovery") : string.Join(", ", c.Old.Ranges)]);
        basis.Add([Tr("Discovery ranges, new"), c.New.Ranges is null ? Tr("no complete discovery") : string.Join(", ", c.New.Ranges)]);
        basis.Add([Tr("Exclusions, earlier"), string.Join(", ", c.Old.Exclusions ?? [])]);
        basis.Add([Tr("Exclusions, new"), string.Join(", ", c.New.Exclusions ?? [])]);
        if (c.OmittedAreas.Count > 0)
        {
            basis.Add([Tr("Hidden by document edits"), string.Join(", ", c.OmittedAreas.Order().Select(ComparisonReport.AreaTitle))]);
            basis.Add([Tr("Note"), ComparisonReport.OmittedNote(c)]);
        }
        if (c.Old.Ranges is null || c.New.Ranges is null) basis.Add([Tr("Note"), ComparisonReport.IncompleteSearchNote]);
        if (c.Changes.Any(x => x.Note == ComparisonReport.ByAddress)) basis.Add([Tr("Note"), ComparisonReport.AddressNote]);
        basis.Add([Tr("Note"), ComparisonReport.GeneralNote]);
        Add(Tr("Basis"), Tr("Basis of comparison"), [Tr("Detail"), Tr("Value")], basis);

        Add(Tr("Changes"), Tr("All changes"), [Tr("Area"), Tr("Group"), Tr("Topic"), Tr("Entry"), Tr("Kind"), Tr("Detail"), Tr("Before"), Tr("After"), Tr("Note")],
            c.Changes.Select(x => (IReadOnlyList<string>)
            [
                ComparisonReport.AreaTitle(x.Area), x.Group, x.Topic, x.Item, ComparisonReport.KindText(x),
                x.Field ?? "", x.Before ?? "", x.After ?? "", x.Note ?? "",
            ]));

        Add(Tr("Configurations"), Tr("Changed lines of the device configurations"), [Tr("Device"), Tr("Status in the run"), Tr("Line"), Tr("Content"), Tr("Note")],
            c.Configs.OrderBy(x => x.Device, StringComparer.OrdinalIgnoreCase).SelectMany(cfg => cfg.Lines.Select(l => (IReadOnlyList<string>)
            [
                cfg.Device, l.Removed ? Tr("earlier") : Tr("new"), l.Number.ToString(Texts.Culture), l.Text,
                cfg.Total > cfg.Lines.Count ? Tr($"truncated: {cfg.Lines.Count.ToString(Texts.Culture)} of "
                                                 + $"{cfg.Total.ToString(Texts.Culture)} lines")
                : cfg.Unordered ? Tr("too many differences: without order") : "",
            ])), numberColumn: 2);

        return new ExcelWorkbook(Tr($"Changes {c.New.Customer}"), c.New.Customer, c.New.Started, sheets,
            Tr($"Changes between the runs of {DateTimeText(c.Old.Started)} and {DateTimeText(c.New.Started)}, as a filterable list. "
               + $"Hidden devices and chapters are omitted as in the report."));
    }
}
