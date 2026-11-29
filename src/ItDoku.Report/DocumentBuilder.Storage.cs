using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Speichersysteme (SNMP): NAS mit Herstellerprofil (Synology, QNAP), dazu Volumes aus HOST-RESOURCES.</summary>
public static partial class DocumentBuilder
{
    private static bool IsStorage(CollectorOutput o) => o.Collector == "snmp" && Str(o.Data["snmp"], "class") == "storage";

    private static Section? StorageSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var read = outputs.Where(IsStorage).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        if (read.Count == 0) return null;
        var section = new Section("Speichersysteme (SNMP)");
        section.Paragraph(read.Count == 1 ? "1 Speichersystem über SNMP gelesen." : $"{read.Count} Speichersysteme über SNMP gelesen.");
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
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[SnmpTitle(o), string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    /// <summary>Volumes aus hrStorageTable (nur bei Speichersystemen gelesen).</summary>
    private static void AddHostStorage(Section s, JsonNode snmp) =>
        AddIfFilled(s, "Datenträger (HOST-RESOURCES)", sub => sub.Table(["Datenträger", "Art", "Größe", "Belegt", "Belegt %"],
            Rows(snmp, "storage").Select(v =>
            {
                var size = Num(v, "sizeBytes");
                var used = Num(v, "usedBytes");
                return (IReadOnlyList<string>)
                [
                    Str(v, "description") ?? Str(v, "index") ?? "", Str(v, "kind") ?? "", Bytes(size), Bytes(used),
                    size is > 0 && used is { } u ? $"{(u * 100 / size.Value).ToString("0", De)} %" : "",
                ];
            })));
}
