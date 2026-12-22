using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Storage systems chapter (SNMP): NAS with vendor profile (Synology, QNAP), plus volumes from
/// HOST-RESOURCES.</summary>
public static partial class DocumentBuilder
{
    private static bool IsStorage(CollectorOutput o) => o.Collector == "snmp" && Str(o.Data["snmp"], "class") == "storage";

    private static Section? StorageSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var read = outputs.Where(IsStorage).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0) return null;
        var section = new Section(Tr("Storage systems (SNMP)"));
        section.Paragraph(read.Count == 1 ? Tr("1 storage system read via SNMP.") : Tr($"{read.Count} storage systems read via SNMP."));
        AddV2cNote(section, read);
        var duplicateTitles = read.GroupBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var o in read)
        {
            var title = SnmpTitle(o);
            var sub = section.Sub(duplicateTitles.Contains(title) ? $"{title} ({o.Target})" : title);
            sub.Key = SectionKeys.Output(o);
            AddSnmpDevice(sub, o);
        }

        var messages = read.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[SnmpTitle(o), string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    /// <summary>Volumes from hrStorageTable (only read for storage systems).</summary>
    private static void AddHostStorage(Section s, JsonNode snmp) =>
        AddIfFilled(s, Tr("Volumes (HOST-RESOURCES)"), sub => sub.Table([Tr("Disks"), Tr("Kind"), Tr("Size"), Tr("Used"), Tr("Used %")],
            Rows(snmp, "storage").Select(v =>
            {
                var size = Num(v, "sizeBytes");
                var used = Num(v, "usedBytes");
                return (IReadOnlyList<string>)
                [
                    Str(v, "description") ?? Str(v, "index") ?? "", Str(v, "kind") ?? "", Bytes(size), Bytes(used),
                    size is > 0 && used is { } u ? $"{(u * 100 / size.Value).ToString("0", Texts.Culture)} %" : "",
                ];
            })));
}
