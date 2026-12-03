using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Kapitel Speichersysteme (SSH-CLI und API): Übersicht und je System ein Abschnitt mit Kapazitäten, Laufwerken, Volumes und
/// Zuordnungen. Von der CLI liegen die geschwärzten Rohausgaben als Datei bei (die Auswertung erfasst nicht jede Firmware).
/// Ohne API-Systeme sieht das Kapitel aus wie vor Etappe 5c.
/// </summary>
public static partial class DocumentBuilder
{
    /// <summary>Ordner neben dem Dokument mit den Rohausgaben der Speicher-CLIs.</summary>
    public const string StorageOutputFolder = "Speichersysteme-Ausgaben";

    /// <summary>Modell eines Speichersystems, gleich ob per CLI („storagecli“) oder API („storageapi“) gelesen.</summary>
    internal static JsonNode? StorageModel(CollectorOutput o) => o.Data["storagecli"] ?? o.Data["storageapi"];

    private static Section? StorageCliSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector is "storagecli" or "storageapi" && o.Status != CollectStatus.Covered).ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => StorageModel(o) is JsonObject).OrderBy(StorageCliName, StringComparer.OrdinalIgnoreCase).ToList();
        var cli = all.Any(o => o.Collector == "storagecli");
        var api = all.Any(o => o.Collector == "storageapi");
        var section = new Section(api ? cli ? "Speichersysteme (API und SSH-CLI)" : "Speichersysteme (API)" : "Speichersysteme (SSH-CLI)");
        var readCli = read.Count(o => o.Collector == "storagecli");
        var readApi = read.Count - readCli;
        if (read.Count == 0)
            section.Paragraph(api
                ? "Kein Speichersystem konnte gelesen werden (siehe Hinweise zur Abfrage)."
                : "Kein Speichersystem konnte per SSH-CLI gelesen werden (siehe Hinweise zur Abfrage).");
        if (readApi > 0)
            section.Paragraph($"{(readApi == 1 ? "Ein Speichersystem wurde" : $"{readApi} Speichersysteme wurden")} über die API des Herstellers gelesen "
                              + "(nur lesende Abfragen einer festen Liste).");
        if (readCli > 0)
            section.Paragraph($"{(readCli == 1 ? "Ein Speichersystem wurde" : $"{readCli} Speichersysteme wurden")} per SSH mit festen Anzeigebefehlen gelesen. Die Ausgaben liegen geschwärzt im "
                              + $"Ordner „{StorageOutputFolder}“ neben diesem Dokument.");
        if (read.Count > 0)
            section.Table(["System", "Plattform", "Modell", "Seriennummer", "Firmware", "Zustand", "Erkannt über"],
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
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[StorageCliName(o), string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    internal static string StorageCliName(CollectorOutput o) => Str(StorageModel(o)?["system"], "name") ?? o.HostName ?? o.Target;

    /// <summary>Dateiname der Rohausgaben (eine Stelle für Dokument und <see cref="ReportWriter"/>); gekürzt wie bei Konfigurationen.</summary>
    public static string StorageOutputFileName(CollectorOutput o) => DeviceFileName(StorageCliName(o), o.Target);

    /// <summary>Inhalt der Datei: je Befehl eine Überschrift und die geschwärzte Ausgabe.</summary>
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
            ("Plattform", $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            ("Adresse", o.Target),
            ("Modell", Str(sys, "model")),
            ("Seriennummer", Str(sys, "serial")),
            ("Firmware", Str(sys, "firmware")),
            ("Zustand", Str(sys, "health")),
            ("Controller", CountText(d, "controllers")),
            ("Laufwerke", CountText(d, "disks")),
            ("Volumes", CountText(d, "volumes")),
            ("Ausgaben", Rows(d, "outputs").Any() ? $"{StorageOutputFolder}/{StorageOutputFileName(o)}" : null),
            ("Erkannt über", Str(d, "detectedBy")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        // Nur was das System selbst meldet (Zustand, Ereignisse); keine eigenen Schwellen.
        var problems = Rows(d, "problems").Select(p => p.ToString()).ToList();
        if (problems.Count > 0) s.Note("Vom System gemeldet: " + string.Join("; ", problems) + ".");

        AddIfFilled(s, "Controller", sub => sub.Table(["Controller", "Seriennummer", "Zustand", "Adresse"],
            Rows(d, "controllers").Select(c => (IReadOnlyList<string>)[Str(c, "name") ?? "", Str(c, "serial") ?? "", Str(c, "status") ?? "", Str(c, "ip") ?? ""])));
        AddIfFilled(s, "Pools", sub => sub.Table(["Pool", "Größe", "Frei", "Belegt", "RAID", "Zustand"],
            Rows(d, "pools").Select(p => (IReadOnlyList<string>)
                [Str(p, "name") ?? "", Str(p, "size") ?? "", Str(p, "free") ?? "", Str(p, "used") ?? "", Str(p, "raid") ?? "", Str(p, "status") ?? ""])));
        AddIfFilled(s, "RAID- und Disk-Gruppen", sub => sub.Table(["Gruppe", "Pool", "RAID", "Größe", "Frei", "Zustand"],
            Rows(d, "groups").Select(g => (IReadOnlyList<string>)
                [Str(g, "name") ?? "", Str(g, "pool") ?? "", Str(g, "raid") ?? "", Str(g, "size") ?? "", Str(g, "free") ?? "", Str(g, "status") ?? ""])));
        AddIfFilled(s, "Laufwerke", sub => sub.Table(["Position", "Typ", "Größe", "Verwendung", "Pool", "Seriennummer", "Zustand"],
            Rows(d, "disks").Select(x => (IReadOnlyList<string>)
            [
                Str(x, "location") ?? "", Str(x, "type") ?? "", Str(x, "size") ?? "", Str(x, "usage") ?? "", Str(x, "pool") ?? "",
                Str(x, "serial") ?? "", Str(x, "status") ?? "",
            ])));
        AddIfFilled(s, "Volumes", sub => sub.Table(["Volume", "Pool", "Größe", "Belegt", "Zustand"],
            Rows(d, "volumes").Select(v => (IReadOnlyList<string>)
                [Str(v, "name") ?? "", Str(v, "pool") ?? "", Str(v, "size") ?? "", Str(v, "used") ?? "", Str(v, "status") ?? ""])));
        AddIfFilled(s, "Hosts und Initiatoren", sub => sub.Table(["Host", "Typ", "Kennungen", "Zugeordnet"],
            Rows(d, "hosts").Select(h => (IReadOnlyList<string>)[Str(h, "name") ?? "", Str(h, "type") ?? "", Str(h, "ids") ?? "", Str(h, "access") ?? ""])));
        AddIfFilled(s, "Zuordnungen (LUN-Mapping)", sub => sub.Table(["Volume", "Host", "LUN", "Ports", "Zugriff"],
            Rows(d, "mappings").Select(m => (IReadOnlyList<string>)
                [Str(m, "volume") ?? "", Str(m, "host") ?? "", Str(m, "lun") ?? "", Str(m, "ports") ?? "", Str(m, "access") ?? ""])));
        AddIfFilled(s, "Replikation", sub => sub.Table(["Name", "Partner", "Zustand"],
            Rows(d, "replication").Select(r => (IReadOnlyList<string>)[Str(r, "name") ?? "", Str(r, "partner") ?? "", Str(r, "status") ?? ""])));
        AddIfFilled(s, "Ereignisse (Warnungen und Fehler)", sub => sub.Table(["Zeit", "Stufe", "Meldung"],
            Rows(d, "events").Select(e => (IReadOnlyList<string>)[Str(e, "time") ?? "", Str(e, "severity") ?? "", Shorten(Str(e, "text") ?? "")])));
        return s;
    }

    private static string? CountText(JsonNode d, string key) => Rows(d, key).Count() is var n and > 0 ? n.ToString(De) : null;
}
