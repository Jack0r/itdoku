using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Kapitel Netzwerkkarte: physische Verbindungen aus LLDP/CDP und MAC-Tabellen, dazu die logische Ansicht (Subnetze und
/// Router aus den Adressen), je als Bild und als Tabelle.
/// </summary>
public static partial class DocumentBuilder
{
    /// <summary>Verbindungen in der Tabelle; viele IP-Telefone sprengten sie sonst. Alle stehen in der draw.io-Datei.</summary>
    internal const int MaxMapLinksShown = 1000;

    /// <summary>Systeme je Subnetz in der Tabelle; alle stehen in den Abschnitten der Systeme.</summary>
    internal const int MaxSubnetSystemsShown = 10;

    private static Section? NetworkMapSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var section = new Section("Netzwerkkarte");
        PhysicalMap(section, outputs);
        LogicalView(section, outputs);
        if (section.Blocks.Count == 0 && section.Subsections.Count == 0) return null;
        // Einmal je Kapitel, sobald es ein Bild gibt (auch nur die logische Ansicht): ReportWriter schreibt dann die draw.io-Datei.
        if (section.Blocks.Concat(section.Subsections.SelectMany(x => x.Blocks)).OfType<FigureBlock>().Any())
            section.Note("Die Karten liegen zusätzlich als draw.io-Datei im Laufordner (eine Seite je Karte, zum Bearbeiten). Word zeigt sie ab "
                         + "Word 2019 bzw. Microsoft 365; ältere Versionen zeigen nur eine graue Fläche. In der HTML-Ansicht lassen sie sich "
                         + "vergrößern und ein Gerät anklicken; bei großen Netzen ist das Bild in Word klein, dann die HTML-Ansicht oder die "
                         + "draw.io-Datei verwenden.");
        return section;
    }

    private static void PhysicalMap(Section section, IReadOnlyList<CollectorOutput> outputs)
    {
        var graph = NetworkMap.Build(outputs);
        if (graph.Links.Count == 0) return;
        var nodes = graph.Nodes.ToDictionary(n => n.Id, StringComparer.Ordinal);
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

        var roots = outputs.Select(o => Str(Field(o.Data["snmp"], "stp"), "rootBridge")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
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
    }

    /// <summary>
    /// Logische Ansicht: Bild nur, wenn ein Router erkannt ist (sonst gäbe es nur lose Subnetz-Kästen); die Tabelle ohne Router
    /// erst ab zwei Subnetzen mit zusammen mindestens zwei Systemen. Ein Server mit zweiter Netzwerkkarte (iSCSI, Sicherung)
    /// zeigt nichts, was nicht in seinem eigenen Abschnitt steht.
    /// </summary>
    private static void LogicalView(Section section, IReadOnlyList<CollectorOutput> outputs)
    {
        var (graph, subnets, overlaps, systems) = LogicalMap.Build(outputs);
        if (graph.Links.Count == 0 && (subnets.Count < 2 || systems < 2)) return;
        var sub = section.Sub("Logische Ansicht");
        var routers = graph.Nodes.Where(n => n.Kind == MapNodeKind.Network).ToList();
        var unknown = routers.Count(r => r.Detail == "Routing unbekannt");
        sub.Paragraph($"{subnets.Count} IPv4-Subnetze aus den gelesenen Adressen und Masken; {routers.Count} Router"
                      + (unknown > 0 ? $", davon {unknown} mit unbekanntem Routing (Adressen in mehreren Subnetzen, ipForwarding nicht gemeldet)." : "."));
        if (graph.Links.Count > 0) sub.Figure(MapLayout.Build(graph, "Netzwerkkarte (logisch)", "Ohne gelesenen Router"));
        sub.Note("Subnetze ergeben sich aus Adresse und Maske der gelesenen Systeme (Windows auch als VM, ESXi-VMkernel, Proxmox, BMC, "
                 + "SNMP-Geräte). Router: Netzwerkgerät mit Adressen in mindestens zwei Subnetzen, das nicht meldet, nicht zu routen "
                 + "(ipForwarding); meldet es nichts dazu, steht „Routing unbekannt“ dabei. USVs, Speichersysteme sowie Server und "
                 + "Hypervisoren mit SNMP-Dienst gelten nicht als Router; ein Linux-Server mit eingeschaltetem Routing (etwa für Docker "
                 + "oder VPN) dagegen schon. Adressen, Masken, Namen und ipForwarding meldet jedes Gerät selbst, ungeprüft. Das VLAN ist "
                 + "nur aus dem Namen der Schnittstelle abgeleitet (z. B. „Vlan10“), nicht gelesen. „Gateway laut Systemen“: von "
                 + "Windows-Servern, Proxmox-Knoten und BMCs eingetragenes Standardgateway, auch wenn der Router selbst nicht gelesen ist.");
        if (overlaps.Count > 0)
            sub.Note("Überlappende Subnetze (meist eine falsche Maske an einem System): "
                     + string.Join("; ", overlaps.Select(o => $"{o.Outer} enthält {o.Inner}")) + ".");
        sub.Table(["Subnetz", "VLAN (abgeleitet)", "Router (Schnittstelle, Adresse)", "Gateway laut Systemen", "Systeme"],
            subnets.Select(s => (IReadOnlyList<string>)
            [
                s.Cidr,
                s.Vlan?.ToString(De) ?? (s.VlanConflict.Count > 0 ? $"widersprüchlich: {string.Join(", ", s.VlanConflict)}" : ""),
                string.Join("; ", s.Gateways.Distinct().Select(g =>
                    $"{g.Router} ({(g.Interface.Length > 0 ? g.Interface + ", " : "")}{g.Address}{(g.RoutingKnown ? "" : "; Routing unbekannt")})")),
                string.Join(", ", s.ReportedGateways),
                string.Join(", ", s.Systems.Take(MaxSubnetSystemsShown))
                + (s.Systems.Count > MaxSubnetSystemsShown ? $" und {s.Systems.Count - MaxSubnetSystemsShown} weitere" : ""),
            ]));
    }
}
