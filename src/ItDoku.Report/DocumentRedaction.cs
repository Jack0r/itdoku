using ItDoku.Core.Model;
using ItDoku.Report.Compare;

namespace ItDoku.Report;

/// <summary>The customer's document edits for one document build; the logo is already read and checked.</summary>
public sealed record RedactionInput(CustomerRedaction Redaction, byte[]? Logo = null);

/// <summary>A chapter for selection in document editing.</summary>
public sealed record ChapterChoice(string Id, string Title);

/// <summary>
/// A device for selection in document editing; <see cref="Facts"/> is saved when hiding (for an already hidden device merged
/// with the saved entry, so that a serial number is not lost if this run does not have it).
/// <see cref="EnvironmentOnly"/>: the device only has queries for the whole environment (vCenter, Proxmox, AD …); they stay in
/// the document when hiding, hardly anything disappears.
/// <see cref="Deselected"/>: deselected in the wizard, known only from discovery (appears in the document only in the "Found
/// but not queried" list).
/// </summary>
public sealed record DeviceChoice(string Label, string Addresses, HiddenDevice Facts, bool Hidden, bool EnvironmentOnly = false, bool Deselected = false);

/// <summary>
/// Applies the document edits (pure functions). What is hidden is the device itself: its own queries and its entry in the
/// device list are dropped before the build, including its own chapter, rows in overviews and nodes on the map. Queries for the
/// whole environment (<see cref="EnvironmentCollectors"/>) stay, even if they ran through this device; lists of other systems
/// (vCenter hosts, domain controllers, LLDP neighbors) can therefore still name it. Chapters and texts are applied to the model
/// afterwards.
/// </summary>
public static class DocumentRedaction
{
    internal static string AssessmentTitle => Tr("Assessment");

    /// <summary>
    /// Queries that stand for the environment rather than for the queried device (domain, vCenter, backup, WLAN controller,
    /// Proxmox cluster): a hidden DC or vCenter server should not take the whole chapter with it.
    /// </summary>
    internal static readonly IReadOnlySet<string> EnvironmentCollectors =
        new HashSet<string>(["activedirectory", "vcenter", "rvtools", "veeam", "wlan", "proxmox"], StringComparer.OrdinalIgnoreCase);

    /// <summary>A query for the whole environment: stays even if its device is hidden.</summary>
    private static bool ForEnvironment(CollectorOutput o) => EnvironmentCollectors.Contains(o.Collector);

    /// <summary>
    /// Removes the queries and devices that belong to hidden devices. Recognition works as in the run comparison (serial
    /// number, MAC, name, address), so that a new address does not undo the hiding.
    /// </summary>
    internal static (IReadOnlyList<CollectorOutput> Outputs, IReadOnlyList<Target> Targets, int HiddenQueries) HideDevices(
        CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        if (redaction.HiddenDevices.Count == 0) return (outputs, targets, 0);
        var origins = HiddenOrigins(redaction, Selectable(targets, outputs));
        if (origins.Count == 0) return (outputs, targets, 0);
        var keptOutputs = outputs.Where(o => !origins.Contains(o.Target) || ForEnvironment(o)).ToList();
        var keptTargets = targets.Where(t => !origins.Contains(t.Address)).ToList();
        return (keptOutputs, keptTargets, outputs.Count - keptOutputs.Count);
    }

    /// <summary>
    /// Suggested findings of a run with the customer's thresholds; hidden devices provide none of their own (environment
    /// queries may name them). One place for document and UI.
    /// </summary>
    public static IReadOnlyList<FindingSuggestion> SuggestFindings(CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var (kept, keptTargets, _) = HideDevices(redaction, targets, outputs);
        return DocumentBuilder.SuggestFindings(kept, redaction.Thresholds, keptTargets);
    }

    /// <summary>Chapters, introduction, contacts, findings and logo on the finished model; a logo that is not PNG or JPEG is
    /// left out.</summary>
    /// <param name="suggestions">Suggestions of this run (from the already filtered raw data); only accepted ones are
    /// included.</param>
    internal static void Apply(DocumentModel doc, RedactionInput input, IReadOnlyList<FindingSuggestion> suggestions)
    {
        var r = input.Redaction;
        doc.Sections.RemoveAll(s => s.Id is { } id && r.Chapter(id)?.Hidden == true);
        foreach (var s in doc.Sections)
        {
            if (s.Id is not { } id || r.Chapter(id) is not { } chapter) continue;
            s.Blocks.InsertRange(0, Paragraphs(chapter.Introduction));
            if (Paragraphs(chapter.Assessment) is { Count: > 0 } assessment) s.Sub(AssessmentTitle).Blocks.AddRange(assessment);
        }

        var front = new List<Section>();
        if (Paragraphs(r.Introduction) is { Count: > 0 } introduction)
        {
            var s = new Section(Tr("Introduction")) { Id = DocumentBuilder.Chapters.Introduction };
            s.Blocks.AddRange(introduction);
            front.Add(s);
        }
        if (ContactsSection(r.Contacts) is { } contacts) front.Add(contacts);
        if (FindingsSection(r, suggestions) is { } findings) front.Add(findings);
        doc.Sections.InsertRange(0, front);
        doc.Logo = input.Logo is { } logo && CustomerRedactions.LogoName(logo) is not null ? logo : null;
    }

    /// <summary>Chapters of a run (built without document edits) for selection; introduction and contacts are maintained by the
    /// document edits themselves.</summary>
    public static IReadOnlyList<ChapterChoice> ChapterChoices(DocumentModel unredacted) =>
        unredacted.Sections.Where(s => s.Id is not null).Select(s => new ChapterChoice(s.Id!, s.Title)).ToList();

    /// <summary>Devices of a run with a query of their own or from the device list, by name; hidden ones marked.</summary>
    public static IReadOnlyList<DeviceChoice> DeviceChoices(CustomerRedaction? redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var devices = Selectable(targets, outputs);
        var hidden = redaction is null ? [] : Matches(redaction, devices).ToDictionary(m => m.Device, m => m.Entry);
        bool EnvironmentOnly(Device d)
        {
            var own = outputs.Where(o => d.Origins.Contains(o.Target, StringComparer.OrdinalIgnoreCase)).ToList();
            return own.Count > 0 && own.All(ForEnvironment);
        }
        var excluded = targets.Where(t => t.Excluded).Select(t => t.Address.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Deselected only if every origin is a deselected target: if it shares the MAC with a queried device, it is the same
        // device.
        bool Deselected(Device d) => d.Origins.Count > 0 && d.Origins.All(o => excluded.Contains(o.Trim()));
        // Deselected ones at the end: with many deselected workstations the queried devices stay together at the top.
        return devices
            .Select(d => hidden.TryGetValue(d, out var entry)
                ? new DeviceChoice(d.DisplayName, d.AddressText, Union(entry, Facts(d)), true, EnvironmentOnly(d), Deselected(d))
                : new DeviceChoice(d.DisplayName, d.AddressText, Facts(d), false, EnvironmentOnly(d), Deselected(d)))
            .OrderBy(c => c.Deselected).ThenBy(c => c.Label, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>Saved entries that found no device in this run (for display: "not in this run").</summary>
    public static IReadOnlyList<HiddenDevice> Unmatched(CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var matched = Matches(redaction, Selectable(targets, outputs)).Select(m => m.Entry).ToHashSet();
        return redaction.HiddenDevices.Where(e => !matched.Contains(e)).ToList();
    }

    /// <summary>Only devices with their own target (query or device list): a host named only by a vCenter list has no chapter
    /// of its own.</summary>
    private static List<Device> Selectable(IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs) =>
        DeviceFacts.Build(targets, outputs).Where(d => d.Origins.Count > 0).ToList();

    private static HashSet<string> HiddenOrigins(CustomerRedaction redaction, List<Device> devices) =>
        Matches(redaction, devices).SelectMany(m => m.Device.Origins).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>As in the run comparison, only stricter for the address: if both sides have names and none matches, it is a
    /// different device.</summary>
    private static List<(HiddenDevice Entry, Device Device)> Matches(CustomerRedaction redaction, List<Device> devices)
    {
        var entries = redaction.HiddenDevices.ToDictionary(e => ToDevice(e), e => e);
        return RunComparer.Match(entries.Keys.ToList(), devices)
            .Where(p => p.By != RunComparer.ByAddress || !NameConflict(p.Old, p.New))
            .Select(p => (entries[p.Old], p.New)).ToList();
    }

    private static bool NameConflict(Device a, Device b) =>
        a.Names.Count > 0 && b.Names.Count > 0 && !a.Names.Any(x => b.Names.Any(y => DocumentBuilder.SameHostName(x, y)));

    /// <summary>Recognizable only by the address: a different device may later be at the same address.</summary>
    public static bool AddressOnly(HiddenDevice e) => e.Serials.Count + e.Macs.Count + e.Names.Count == 0;

    private static HiddenDevice Union(HiddenDevice saved, HiddenDevice current) => new()
    {
        Label = current.Label.Length > 0 ? current.Label : saved.Label,
        Serials = Merge(saved.Serials, current.Serials), Macs = Merge(saved.Macs, current.Macs),
        // Do not collect addresses: a different device may meanwhile be at an old address.
        Names = Merge(saved.Names, current.Names), Addresses = current.Addresses.Count > 0 ? current.Addresses : saved.Addresses,
    };

    private static List<string> Merge(List<string> a, List<string> b) => a.Concat(b).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static Device ToDevice(HiddenDevice e)
    {
        var d = new Device();
        d.Serials.UnionWith(e.Serials);
        d.Macs.UnionWith(e.Macs);
        d.Names.UnionWith(e.Names);
        d.Addresses.UnionWith(e.Addresses);
        return d;
    }

    private static HiddenDevice Facts(Device d) => new()
    {
        Label = d.DisplayName, Serials = [.. d.Serials], Macs = [.. d.Macs], Names = [.. d.Names], Addresses = [.. d.Addresses],
    };

    /// <summary>Accepted suggestions (with their own priority and recommendation) and own findings, by priority.</summary>
    private static Section? FindingsSection(CustomerRedaction r, IReadOnlyList<FindingSuggestion> suggestions)
    {
        // A hidden chapter takes its findings with it: otherwise they would bring names from it back into the document.
        var rows = suggestions
            .Where(s => r.Chapter(s.Chapter)?.Hidden != true)
            .Select(s => (Suggestion: s, Choice: r.Finding(s.Key)))
            .Where(x => x.Choice?.Decision == FindingDecision.Accepted)
            .Select(x => (Priority: x.Choice!.Priority ?? x.Suggestion.Priority, x.Suggestion.Text,
                Recommendation: string.IsNullOrWhiteSpace(x.Choice.Recommendation) ? x.Suggestion.Recommendation : DocumentBuilder.Flatten(x.Choice.Recommendation)))
            // Table cells have no line breaks: multi-line input becomes one line.
            .Concat(r.ManualFindings.Select(m => (m.Priority,
                Text: string.IsNullOrWhiteSpace(m.Subject) ? DocumentBuilder.Flatten(m.Text) : $"{DocumentBuilder.Flatten(m.Subject)}: {DocumentBuilder.Flatten(m.Text)}",
                Recommendation: DocumentBuilder.Flatten(m.Recommendation))))
            .OrderBy(x => x.Priority).ToList();
        if (rows.Count == 0) return null;
        var s = new Section(Tr("Findings and recommendations")) { Id = DocumentBuilder.Chapters.Findings };
        s.Table([Tr("Priority"), Tr("Finding"), Tr("Recommendation")],
            rows.Select(x => (IReadOnlyList<string>)[DocumentBuilder.PriorityText(x.Priority), x.Text, x.Recommendation]),
            Tr("As of this run. The values (age, free space, expiry) apply at the time of the query."));
        return s;
    }

    private static Section? ContactsSection(IReadOnlyList<RedactionContact> contacts)
    {
        if (contacts.Count == 0) return null;
        var s = new Section(Tr("Contacts")) { Id = DocumentBuilder.Chapters.Contacts };
        s.Table(["", "Name", Tr("Job title"), Tr("Phone"), Tr("Email")],
            contacts.OrderBy(c => c.Side).Select(c => (IReadOnlyList<string>)
            [
                c.Side == ContactSide.Customer ? Tr("Customer") : Tr("Service provider"), c.Name.Trim(), c.Role?.Trim() ?? "", c.Phone?.Trim() ?? "",
                c.Email?.Trim() ?? "",
            ]));
        return s;
    }

    /// <summary>One paragraph per line: Word and HTML do not take a line break from the text within a paragraph.</summary>
    private static List<Block> Paragraphs(string? text) =>
        (text ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Select(l => (Block)new ParagraphBlock(l)).ToList();
}
