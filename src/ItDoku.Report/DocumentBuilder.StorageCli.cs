using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Storage systems chapter (SSH CLI and API): overview and one section per system with capacities, drives, volumes and
/// mappings. From the CLI the redacted raw outputs are enclosed as a file (parsing does not cover every firmware).
/// Without API systems the chapter looks as it did before stage 5c.
/// </summary>
public static partial class DocumentBuilder
{
    /// <summary>Folder next to the document with the raw outputs of the storage CLIs.</summary>
    public const string StorageOutputFolder = "Storage-Outputs";

    /// <summary>Model of a storage system, whether read via CLI ("storagecli") or API ("storageapi").</summary>
    internal static JsonNode? StorageModel(CollectorOutput o) => o.Data["storagecli"] ?? o.Data["storageapi"];

    private static Section? StorageCliSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector is "storagecli" or "storageapi" && o.Status != CollectStatus.Covered).ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => StorageModel(o) is JsonObject).OrderBy(StorageCliName, StringComparer.OrdinalIgnoreCase).ToList();
        var cli = all.Any(o => o.Collector == "storagecli");
        var api = all.Any(o => o.Collector == "storageapi");
        var section = new Section(api ? cli ? Tr("Storage systems (API and SSH CLI)") : Tr("Storage systems (API)") : Tr("Storage systems (SSH CLI)"));
        var readCli = read.Count(o => o.Collector == "storagecli");
        var readApi = read.Count - readCli;
        if (read.Count == 0)
            section.Paragraph(api
                ? Tr("No storage system could be read (see notes on the query).")
                : Tr("No storage system could be read via SSH CLI (see notes on the query)."));
        if (readApi > 0)
            section.Paragraph(Tr($"{(readApi == 1 ? Tr("One storage system was") : Tr($"{readApi} storage systems were"))} read via "
                                 + $"the vendor's API (read-only queries from a fixed list only)."));
        if (readCli > 0)
            section.Paragraph(Tr($"{(readCli == 1 ? Tr("One storage system was") : Tr($"{readCli} storage systems were"))} read via "
                                 + $"SSH with fixed show commands. The outputs are stored, redacted, in the folder \"{StorageOutputFolder}\" "
                                 + $"next to this document."));
        if (read.Count > 0)
            section.Table(["System", Tr("Platform"), Tr("Model"), Tr("Serial number"), "Firmware", Tr("State"), Tr("Detected via")],
                read.Select(o =>
                {
                    var d = StorageModel(o)!;
                    var sys = d["system"];
                    return (IReadOnlyList<string>)
                    [
                        StorageCliName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(sys, "model") ?? "", Str(sys, "serial") ?? "",
                        Str(sys, "firmware") ?? "", Str(sys, "health") ?? "", Str(d, "detectedBy") ?? "",
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(o.Collector == "storageapi" ? StorageApiSystemSection(o) : StorageCliSystemSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[StorageCliName(o), string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    internal static string StorageCliName(CollectorOutput o) => Str(StorageModel(o)?["system"], "name") ?? o.HostName ?? o.Target;

    /// <summary>File name of the raw outputs (one place for document and <see cref="ReportWriter"/>); shortened as for
    /// configurations.</summary>
    public static string StorageOutputFileName(CollectorOutput o) => DeviceFileName(StorageCliName(o), o.Target);

    /// <summary>Content of the file: a heading and the redacted output per command.</summary>
    public static string? StorageOutputText(CollectorOutput o)
    {
        var raw = Rows(o.Data["storagecli"], "outputs").ToList();
        if (raw.Count == 0) return null;
        var text = new StringBuilder();
        foreach (var r in raw)
            text.Append("### ").Append(Str(r, "command")).Append('\n').Append(Str(r, "text")).Append("\n\n");
        return text.ToString();
    }

    private static Section StorageCliSystemSection(CollectorOutput o)
    {
        var d = o.Data["storagecli"]!;
        var sys = d["system"];
        var s = new Section(StorageCliName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            (Tr("Platform"), $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            (Tr("Address"), o.Target),
            (Tr("Model"), Str(sys, "model")),
            (Tr("Serial number"), Str(sys, "serial")),
            ("Firmware", Str(sys, "firmware")),
            (Tr("State"), Str(sys, "health")),
            ("Controller", CountText(d, "controllers")),
            (Tr("Drives"), CountText(d, "disks")),
            ("Volumes", CountText(d, "volumes")),
            (Tr("Outputs"), Rows(d, "outputs").Any() ? $"{StorageOutputFolder}/{StorageOutputFileName(o)}" : null),
            (Tr("Detected via"), Str(d, "detectedBy")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        // Only what the system itself reports (state, events); no own thresholds.
        var problems = Rows(d, "problems").Select(p => p.ToString()).ToList();
        if (problems.Count > 0) s.Note(Tr($"Reported by the system: {string.Join("; ", problems)}."));

        AddIfFilled(s, "Controller", sub => sub.Table(["Controller", Tr("Serial number"), Tr("State"), Tr("Address")],
            Rows(d, "controllers").Select(c => (IReadOnlyList<string>)[Str(c, "name") ?? "", Str(c, "serial") ?? "", Str(c, "status") ?? "", Str(c, "ip") ?? ""])));
        AddIfFilled(s, "Pools", sub => sub.Table(["Pool", Tr("Size"), Tr("Free"), Tr("Used"), "RAID", Tr("State")],
            Rows(d, "pools").Select(p => (IReadOnlyList<string>)
                [Str(p, "name") ?? "", Str(p, "size") ?? "", Str(p, "free") ?? "", Str(p, "used") ?? "", Str(p, "raid") ?? "", Str(p, "status") ?? ""])));
        AddIfFilled(s, Tr("RAID and disk groups"), sub => sub.Table([Tr("Group"), "Pool", "RAID", Tr("Size"), Tr("Free"), Tr("State")],
            Rows(d, "groups").Select(g => (IReadOnlyList<string>)
                [Str(g, "name") ?? "", Str(g, "pool") ?? "", Str(g, "raid") ?? "", Str(g, "size") ?? "", Str(g, "free") ?? "", Str(g, "status") ?? ""])));
        AddIfFilled(s, Tr("Drives"), sub => sub.Table(["Position", Tr("Type"), Tr("Size"), Tr("Usage"), "Pool", Tr("Serial number"), Tr("State")],
            Rows(d, "disks").Select(x => (IReadOnlyList<string>)
            [
                Str(x, "location") ?? "", Str(x, "type") ?? "", Str(x, "size") ?? "", Str(x, "usage") ?? "", Str(x, "pool") ?? "",
                Str(x, "serial") ?? "", Str(x, "status") ?? "",
            ])));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Pool", Tr("Size"), Tr("Used"), Tr("State")],
            Rows(d, "volumes").Select(v => (IReadOnlyList<string>)
                [Str(v, "name") ?? "", Str(v, "pool") ?? "", Str(v, "size") ?? "", Str(v, "used") ?? "", Str(v, "status") ?? ""])));
        AddIfFilled(s, Tr("Hosts and initiators"), sub => sub.Table(["Host", Tr("Type"), Tr("Identifiers"), Tr("Mapped")],
            Rows(d, "hosts").Select(h => (IReadOnlyList<string>)[Str(h, "name") ?? "", Str(h, "type") ?? "", Str(h, "ids") ?? "", Str(h, "access") ?? ""])));
        AddIfFilled(s, Tr("Mappings (LUN mapping)"), sub => sub.Table(["Volume", "Host", "LUN", "Ports", Tr("Access")],
            Rows(d, "mappings").Select(m => (IReadOnlyList<string>)
                [Str(m, "volume") ?? "", Str(m, "host") ?? "", Str(m, "lun") ?? "", Str(m, "ports") ?? "", Str(m, "access") ?? ""])));
        AddIfFilled(s, Tr("Replication"), sub => sub.Table(["Name", "Partner", Tr("State")],
            Rows(d, "replication").Select(r => (IReadOnlyList<string>)[Str(r, "name") ?? "", Str(r, "partner") ?? "", Str(r, "status") ?? ""])));
        AddIfFilled(s, Tr("Events (warnings and errors)"), sub => sub.Table([Tr("Time"), Tr("Severity"), Tr("Message")],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Shorten(Str(e, "text") ?? "")])));
        return s;
    }

    private static string? CountText(JsonNode d, string key) => Rows(d, key).Count() is var n and > 0 ? n.ToString(Texts.Culture) : null;
}
