using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Netzwerkkarte: physische Verbindungen aus LLDP/CDP und MAC-Tabellen, als Bild und als Tabelle.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Verbindungen in der Tabelle; viele IP-Telefone sprengten sie sonst. Alle stehen in der draw.io-Datei.</summary>
    internal const int MaxMapLinksShown = 1000;

    private static Section? NetworkMapSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var graph = NetworkMap.Build(outputs);
        if (graph.Links.Count == 0) return null;
        var nodes = graph.Nodes.ToDictionary(n => n.Id, StringComparer.Ordinal);
        var section = new Section("Netzwerkkarte");
        var reported = graph.Links.Count(l => !l.Derived);
        var unread = graph.Nodes.Count(n => n.Kind == MapNodeKind.Unread);
        section.Paragraph($"{graph.Nodes.Count - unread} gelesene Geräte, {unread} nur als Nachbar bekannt; {graph.Links.Count} Verbindungen: "
                          + $"{reported} von LLDP/CDP gemeldet, {graph.Links.Count - reported} aus MAC-Tabellen abgeleitet.");
        section.Figure(MapLayout.Build(graph, "Netzwerkkarte (physisch)"));

        var thresholds = outputs.Select(o => Num(o.Data["snmp"], "uplinkMacs")).OfType<decimal>().Distinct().Order().ToList();
        var threshold = thresholds.Count == 0 ? NetworkMapSettings.DefaultUplinkMacs.ToString(De) : string.Join(" bzw. ", thresholds.Select(t => t.ToString("0", De)));
        section.Note("Durchgezogene Linien: von LLDP oder CDP gemeldet. Gestrichelt: aus MAC-Tabellen abgeleitet; ein Port ohne Nachbarmeldung "
                     + $"mit mindestens {threshold} weiteren MAC-Adressen gilt dabei als Uplink (Einstellung des Projekts), bekannte Systeme werden "
                     + "ihm nur zugeordnet, wenn kein anderer Port in Frage kommt. Rot gepunktet: Port von Spanning Tree blockiert. Gestrichelter "
                     + "Rahmen: Gerät nur als Nachbar bekannt, nicht gelesen. Kräftiger Rahmen: STP-Root-Bridge. Virtuelle Maschinen stehen nicht "
                     + "auf der Karte, Endgeräte nur als Anzahl je Switch (bei Hyper-V-Hosts zählen unbekannte MAC-Adressen mit dem "
                     + "Hyper-V-Präfix 00:15:5D als VM). Einseitige LLDP/CDP-Meldungen sind nicht bestätigt: Jedes Gerät kann beliebige "
                     + "Nachbardaten senden; „beidseitig“ heißt, beide gelesenen Geräte melden die Verbindung.");
        section.Note("Die Karte liegt zusätzlich als draw.io-Datei im Laufordner (zum Bearbeiten). Word zeigt sie ab Word 2019 bzw. Microsoft 365; "
                     + "ältere Versionen zeigen nur eine graue Fläche. In der HTML-Ansicht lässt sie sich vergrößern und ein Gerät anklicken; "
                     + "bei großen Netzen ist das Bild in Word klein, dann die HTML-Ansicht oder die draw.io-Datei verwenden.");

        var roots = outputs.Select(o => Str(o.Data["snmp"]?["stp"], "rootBridge")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (roots.Count > 1)
            section.Note($"Die Geräte melden {roots.Count} verschiedene STP-Root-Bridges ({string.Join(", ", roots.Order(StringComparer.Ordinal))}): "
                         + "getrennte Spanning-Tree-Bereiche oder Spanning Tree je VLAN (gelesen wird nur die Instanz der BRIDGE-MIB).");

        string Name(string id) => nodes[id].Kind == MapNodeKind.Unread ? $"{nodes[id].Label} (nicht gelesen)" : nodes[id].Label;
        var links = section.Sub("Verbindungen");
        links.Table(["Gerät", "Port", "Gegenstelle", "Port Gegenstelle", "Quelle", "Hinweis"],
            graph.Links.Take(MaxMapLinksShown).Select(l => (IReadOnlyList<string>)
            [
                Name(l.A), l.PortA ?? "", Name(l.B), l.PortB ?? "", MapLayout.SourceText(l),
                string.Join("; ", new[] { l.Lag is null ? null : $"LAG {l.Lag}", l.Blocked ? "von STP blockiert" : null, l.Note }.Where(t => t is not null)),
            ]));
        if (graph.Links.Count > MaxMapLinksShown)
            links.Note($"Die ersten {MaxMapLinksShown} von {graph.Links.Count} Verbindungen; die übrigen ergeben sich aus den Rohdaten (Nachbarn und MAC-Tabellen je Gerät).");

        if (graph.Ambiguous.Count > 0)
            section.Sub("Nicht eindeutig zugeordnet").Table(["System", "Hinweis"],
                graph.Ambiguous.Select(a => (IReadOnlyList<string>)[a.Device, a.Text]));
        return section;
    }
}
