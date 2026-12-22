using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>Builds the document model of the change report from a <see cref="RunComparison"/> (Word and HTML like the
/// documentation).</summary>
public static class ComparisonReport
{
    /// <summary>
    /// Chapters of the main document whose hiding in the document edits also leaves out the area in the change report. The
    /// devices
    /// stay: the document edits hide them individually.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, CompareArea> ChapterAreas = new Dictionary<string, CompareArea>(StringComparer.OrdinalIgnoreCase)
    {
        [DocumentBuilder.Chapters.ActiveDirectory] = CompareArea.ActiveDirectory,
        [DocumentBuilder.Chapters.Firewall] = CompareArea.Firewall,
        [DocumentBuilder.Chapters.NetCli] = CompareArea.Config,
    };

    internal static string AreaTitle(CompareArea area) => AreaTitles[area];

    private static IReadOnlyDictionary<CompareArea, string> AreaTitles => AreaTitlesByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyDictionary<CompareArea, string>> AreaTitlesByLanguage = new(() => new Dictionary<CompareArea, string>
    {
        [CompareArea.Devices] = Tr("Devices and versions"),
        [CompareArea.ActiveDirectory] = "Active Directory",
        [CompareArea.Firewall] = Tr("Firewall rules"),
        [CompareArea.Config] = Tr("Device configurations"),
    });

    public static DocumentModel Build(RunComparison c)
    {
        var doc = new DocumentModel { Title = Tr($"Changes {c.New.Customer}"), Customer = c.New.Customer, Date = c.New.Started };
        doc.Sections.Add(Basis(c));
        doc.Sections.Add(Devices(c));
        if (!c.OmittedAreas.Contains(CompareArea.ActiveDirectory))
            doc.Sections.Add(Grouped(c, CompareArea.ActiveDirectory, AreaTitles[CompareArea.ActiveDirectory], Tr("Active Directory was not read in either of the two runs.")));
        if (!c.OmittedAreas.Contains(CompareArea.Firewall))
            doc.Sections.Add(Grouped(c, CompareArea.Firewall, AreaTitles[CompareArea.Firewall], Tr("No firewall rules were read in either of the two runs.")));
        if (!c.OmittedAreas.Contains(CompareArea.Config)) doc.Sections.Add(Configs(c));
        return doc;
    }

    internal static string RunText(RunSide r) => Tr($"{DateTimeText(r.Started)} (folder {r.Folder})");

    private static Section Basis(RunComparison c)
    {
        var s = new Section(Tr("Basis of comparison"));
        s.KeyValues(
            (Tr("Earlier run"), RunText(c.Old)),
            (Tr("New run"), RunText(c.New)),
            (Tr("Changes"), c.ChangeCount.ToString(Texts.Culture)),
            (Tr("First recorded"), c.FirstReadCount.ToString(Texts.Culture)),
            (Tr("Not comparable"), c.NotComparableCount.ToString(Texts.Culture)));
        var oldRanges = c.Old.Ranges is null ? null : string.Join(", ", c.Old.Ranges);
        var newRanges = c.New.Ranges is null ? null : string.Join(", ", c.New.Ranges);
        var oldEx = string.Join(", ", c.Old.Exclusions ?? []);
        var newEx = string.Join(", ", c.New.Exclusions ?? []);
        if (oldRanges != newRanges || oldEx != newEx)
            s.Table([Tr("Run"), Tr("Discovery ranges"), Tr("Exclusions")],
                [[Tr("earlier"), oldRanges ?? Tr("no complete discovery"), oldEx], [Tr("new"), newRanges ?? Tr("no complete discovery"), newEx]],
                Tr("The discovery ranges of the runs differ"));
        if (c.Old.Ranges is null || c.New.Ranges is null) s.Note(IncompleteSearchNote);
        // Name only the areas actually compared (hidden ones are stated in the note below).
        var compared = new List<string> { Tr("the devices with their versions (operating system, build, BIOS, firmware, software)") };
        if (!c.OmittedAreas.Contains(CompareArea.ActiveDirectory))
            compared.Add(Tr("Active Directory (privileged groups, group policies, organizational units, trusts, password policy, "
                            + "accounts)"));
        if (!c.OmittedAreas.Contains(CompareArea.Firewall)) compared.Add(Tr("the rules of the firewalls"));
        if (!c.OmittedAreas.Contains(CompareArea.Config)) compared.Add(Tr("the configurations of the switches and routers"));
        s.Paragraph(Tr($"The comparison covers {(compared.Count == 1 ? compared[0] : Tr($"{string.Join(", ", compared[..^1])} and {compared[^1]}"))}."));
        if (c.OmittedAreas.Count > 0) s.Note(OmittedNote(c));
        s.Note(GeneralNote);
        return s;
    }

    // Notes on the comparison baseline, also for the Excel version (one place for the wording).
    internal static string IncompleteSearchNote => Tr("Without a fully completed device discovery in both runs, no device that depends only on discovery appears as \"new\" or "
           + "\"no longer found\": such devices are listed under \"first recorded\" or \"not comparable\".");

    internal static string GeneralNote => Tr("Anything that was not read in one of the runs (no connection, missing permissions, not queried) is listed under \"not "
           + "comparable\" and never as \"removed\". Running values such as free space, uptime, last logon and hit counters do not "
           + "count as changes. Passwords and keys are already redacted in the raw data, so changes to them cannot be detected. The "
           + "report also contains details from the earlier run (removed accounts, old configuration lines): if the earlier run is "
           + "deleted, they are retained here.");

    internal static string AddressNote => Tr("Devices recognized by address are matched with uncertainty (e.g. an address reassigned "
                                           + "by DHCP).");

    internal static string ByAddress => Tr("recognized by address");

    internal static string OmittedNote(RunComparison c) =>
        Tr($"In addition, hidden by document edits and therefore not compared: "
           + $"{string.Join(", ", c.OmittedAreas.Order().Select(a => AreaTitles[a]))}.");

    /// <summary>Kind of a single change; a removed device is called "no longer found" (it was merely not seen
    /// anymore).</summary>
    internal static string KindText(Change x) => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed } ? Tr("no longer found") : KindText(x.Kind);

    internal static string KindText(ChangeKind k) => k switch
    {
        ChangeKind.Added => Tr("new"),
        ChangeKind.Removed => Tr("removed"),
        ChangeKind.Changed => Tr("changed"),
        ChangeKind.Moved => Tr("moved"),
        ChangeKind.FirstRead => Tr("first recorded"),
        _ => Tr("not comparable"),
    };

    private static Section Devices(RunComparison c)
    {
        var s = new Section(AreaTitles[CompareArea.Devices]);
        var all = c.Changes.Where(x => x.Area == CompareArea.Devices).ToList();
        if (all.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(CompareArea.Devices) ? Tr("No changes to devices and versions.") : Tr("No devices were found in either of the two runs."));
            return s;
        }
        var added = all.Where(x => x.Kind == ChangeKind.Added).ToList();
        var removed = all.Where(x => x.Kind == ChangeKind.Removed).ToList();
        var changed = all.Where(x => x.Kind == ChangeKind.Changed).ToList();
        var other = all.Where(x => x.Kind is ChangeKind.NotComparable or ChangeKind.FirstRead).ToList();
        s.Paragraph(Tr($"{added.Count} new, {removed.Count} no longer found, {changed.Count} changed details, "
                       + $"{other.Count(x => x.Kind == ChangeKind.NotComparable)} not comparable."));
        s.Table([Tr("Device"), Tr("Details")], added.Select(x => (IReadOnlyList<string>)[x.Item, x.Note ?? ""]), Tr("New devices"));
        s.Table([Tr("Device"), Tr("Details in the earlier run")], removed.Select(x => (IReadOnlyList<string>)[x.Item, x.Note ?? ""]),
            Tr("No longer found (searched for in the discovery range of the new run)"));
        s.Table([Tr("Device"), Tr("Detail"), Tr("Before"), Tr("After"), Tr("Recognized by")],
            changed.Select(x => (IReadOnlyList<string>)[x.Item, x.Field ?? "", x.Before ?? "", x.After ?? "", (x.Note ?? "").Replace(Tr($"recognized by {""}"), "")]),
            Tr("Changed details"));
        s.Table([Tr("Device"), Tr("Status in the run")], other.Select(x => (IReadOnlyList<string>)[x.Item, $"{KindText(x.Kind)}: {x.Note}"]),
            Tr("Not comparable or first recorded"));
        if (changed.Any(x => x.Note == ByAddress)) s.Note(AddressNote);
        return s;
    }

    private static Section Grouped(RunComparison c, CompareArea area, string title, string none)
    {
        var s = new Section(title);
        var all = c.Changes.Where(x => x.Area == area).ToList();
        if (all.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(area) ? Tr("No changes.") : none);
            return s;
        }
        foreach (var group in all.GroupBy(x => x.Group).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var sub = s.Sub(group.Key);
            var changes = group.Where(x => x.Kind is not (ChangeKind.NotComparable or ChangeKind.FirstRead)).ToList();
            var other = group.Where(x => x.Kind is ChangeKind.NotComparable or ChangeKind.FirstRead).ToList();
            if (changes.Count == 0) sub.Paragraph(Tr("No changes in the comparable areas."));
            sub.Table([Tr("Area"), Tr("Entry"), Tr("Change"), Tr("Detail"), Tr("Before"), Tr("After")],
                changes.Select(x => (IReadOnlyList<string>)
                [
                    x.Topic, x.Item, KindText(x.Kind), x.Field ?? "",
                    x.Kind == ChangeKind.Removed ? x.Note ?? "" : x.Before ?? "",
                    x.Kind == ChangeKind.Added ? x.Note ?? "" : x.After ?? "",
                ]));
            sub.Table([Tr("Area"), Tr("Status in the run")], other.Select(x => (IReadOnlyList<string>)[x.Topic, $"{KindText(x.Kind)}: {x.Note}"]),
                Tr("Not comparable or first recorded"));
        }
        if (area == CompareArea.ActiveDirectory)
            s.Note(Tr("The account lists contain names of people: check before passing on. ITDoku does not store a complete user "
                      + "list; new or deleted accounts outside the privileged groups and the lists only appear as a changed count."));
        if (area == CompareArea.Firewall)
            s.Note(Tr("\"Moved\": The rule is in a different place relative to the other rules; since rules are checked from top to "
                      + "bottom, this can change the effect. Positions that shift only because of new or removed rules do not count. "
                      + "Rules without an ID and without a name are matched by their number; a new rule before them shifts this "
                      + "matching."));
        return s;
    }

    private static Section Configs(RunComparison c)
    {
        var s = new Section(AreaTitles[CompareArea.Config]);
        var other = c.Changes.Where(x => x.Area == CompareArea.Config).ToList();
        if (c.Configs.Count == 0 && other.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(CompareArea.Config)
                ? Tr("No changes to the configurations read from the switches and routers.")
                : Tr("No switch or router configuration was read in either of the two runs."));
            return s;
        }
        foreach (var cfg in c.Configs.OrderBy(x => x.Device, StringComparer.OrdinalIgnoreCase))
        {
            var sub = s.Sub(cfg.Device);
            sub.Paragraph(cfg.Total == 1 ? Tr("1 changed line.") : Tr($"{cfg.Total.ToString(Texts.Culture)} changed lines."));
            if (cfg.Unordered)
                sub.Note(Tr("Too many differences for a line-by-line comparison: only which lines were removed and added is listed, "
                            + "not where."));
            sub.Table(["", Tr("Line"), Tr("Content")], cfg.Lines.Select(l => (IReadOnlyList<string>)[l.Removed ? "−" : "+", l.Number.ToString(Texts.Culture), l.Text]));
            if (cfg.Total > cfg.Lines.Count)
                sub.Note(Tr($"Shortened to the first {cfg.Lines.Count.ToString(Texts.Culture)} lines; both configurations are "
                            + $"complete in the run folders."));
        }
        s.Table([Tr("Device"), Tr("Status in the run")], other.Select(x => (IReadOnlyList<string>)[x.Item, $"{KindText(x.Kind)}: {x.Note}"]),
            Tr("Not comparable or first recorded"));
        s.Note(Tr("\"−\" is in the earlier run (line number there), \"+\" in the new one. Timestamps and size information of the "
                  + "configuration do not count."));
        return s;
    }
}
