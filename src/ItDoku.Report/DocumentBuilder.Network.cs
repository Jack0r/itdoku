using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Network map chapter: physical connections from LLDP/CDP and MAC tables, plus the logical view (subnets and
/// routers from the addresses), each as an image and as a table.
/// </summary>
public static partial class DocumentBuilder
{
    /// <summary>Connections in the table; many IP phones would otherwise blow it up. All are in the draw.io file.</summary>
    internal const int MaxMapLinksShown = 1000;

    /// <summary>Systems per subnet in the table; all are in the systems' sections.</summary>
    internal const int MaxSubnetSystemsShown = 10;

    private static Section? NetworkMapSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var section = new Section(Tr("Network map"));
        PhysicalMap(section, outputs);
        LogicalView(section, outputs);
        if (section.Blocks.Count == 0 && section.Subsections.Count == 0) return null;
        // Once per chapter, as soon as there is an image (even only the logical view): ReportWriter then writes the draw.io
        // file.
        if (section.Blocks.Concat(section.Subsections.SelectMany(x => x.Blocks)).OfType<FigureBlock>().Any())
            section.Note(Tr("The maps are also stored as a draw.io file in the run folder (one page per map, for editing). Word "
                            + "displays them from Word 2019 or Microsoft 365 onwards; older versions show only a gray area. In the "
                            + "HTML view they can be enlarged and a device can be clicked; for large networks the image in Word is "
                            + "small, so use the HTML view or the draw.io file instead."));
        return section;
    }

    private static void PhysicalMap(Section section, IReadOnlyList<CollectorOutput> outputs)
    {
        var graph = NetworkMap.Build(outputs);
        if (graph.Links.Count == 0) return;
        var nodes = graph.Nodes.ToDictionary(n => n.Id, StringComparer.Ordinal);
        var reported = graph.Links.Count(l => !l.Derived);
        var unread = graph.Nodes.Count(n => n.Kind == MapNodeKind.Unread);
        section.Paragraph(Tr($"{graph.Nodes.Count - unread} devices read, {unread} known only as neighbors; {graph.Links.Count} "
                             + $"connections: {reported} reported by LLDP/CDP, {graph.Links.Count - reported} derived from MAC tables."));
        section.Figure(MapLayout.Build(graph, Tr("Network map (physical)")));

        var thresholds = outputs.Select(o => Num(o.Data["snmp"], "uplinkMacs")).OfType<decimal>().Distinct().Order().ToList();
        var threshold = thresholds.Count == 0 ? NetworkMapSettings.DefaultUplinkMacs.ToString(Texts.Culture) : string.Join(Tr(" and/or "), thresholds.Select(t => t.ToString("0", Texts.Culture)));
        section.Note(Tr($"Solid lines: reported by LLDP or CDP. Dashed: derived from MAC tables; a port without a neighbor report "
                        + $"that has at least {threshold} further MAC addresses counts as an uplink (project setting), and known "
                        + $"systems are assigned to it only if no other port is a candidate. Red dotted: port blocked by Spanning Tree. "
                        + $"Dashed frame: device known only as a neighbor, not read. Bold frame: STP root bridge. Virtual machines are "
                        + $"not shown on the map, end devices only as a count per switch (on Hyper-V hosts, unknown MAC addresses with "
                        + $"the Hyper-V prefix 00:15:5D count as VMs). One-sided LLDP/CDP reports are not confirmed: any device can "
                        + $"send arbitrary neighbor data; \"both sides\" means that both devices read report the connection."));

        var roots = outputs.Select(o => Str(Field(o.Data["snmp"], "stp"), "rootBridge")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (roots.Count > 1)
            section.Note(Tr($"The devices report {roots.Count} different STP root bridges ({string.Join(", ", roots.Order(StringComparer.Ordinal))}): "
                            + $"separate spanning tree domains or per-VLAN Spanning Tree (only the BRIDGE-MIB instance is read)."));

        string Name(string id) => nodes[id].Kind == MapNodeKind.Unread ? Tr($"{nodes[id].Label} (not read)") : nodes[id].Label;
        var links = section.Sub(Tr("Connections"));
        links.Table([Tr("Device"), "Port", Tr("Remote end"), Tr("Remote port"), Tr("Source"), Tr("Note")],
            graph.Links.Take(MaxMapLinksShown).Select(l => (IReadOnlyList<string>)
            [
                Name(l.A), l.PortA ?? "", Name(l.B), l.PortB ?? "", MapLayout.SourceText(l),
                string.Join("; ", new[] { l.Lag is null ? null : $"LAG {l.Lag}", l.Blocked ? Tr("blocked by STP") : null, l.Note }.Where(t => t is not null)),
            ]));
        if (graph.Links.Count > MaxMapLinksShown)
            links.Note(Tr($"The first {MaxMapLinksShown} of {graph.Links.Count} connections; the others follow from the raw data "
                          + $"(neighbors and MAC tables per device)."));

        if (graph.Ambiguous.Count > 0)
            section.Sub(Tr("Not uniquely assigned")).Table(["System", Tr("Note")],
                graph.Ambiguous.Select(a => (IReadOnlyList<string>)[a.Device, a.Text]));
    }

    /// <summary>
    /// Logical view: image only if a router is detected (otherwise there would only be loose subnet boxes); the table without a
    /// router
    /// only from two subnets with together at least two systems. A server with a second network card (iSCSI, backup)
    /// shows nothing that is not in its own section.
    /// </summary>
    private static void LogicalView(Section section, IReadOnlyList<CollectorOutput> outputs)
    {
        var (graph, subnets, overlaps, systems) = LogicalMap.Build(outputs);
        if (graph.Links.Count == 0 && (subnets.Count < 2 || systems < 2)) return;
        var sub = section.Sub(Tr("Logical view"));
        var routers = graph.Nodes.Where(n => n.Kind == MapNodeKind.Network).ToList();
        var unknown = routers.Count(r => r.Detail == Tr("Routing unknown"));
        sub.Paragraph(Tr($"{subnets.Count} IPv4 subnets from the addresses and masks read; {routers.Count} routers{(unknown > 0 ? Tr($", of which {unknown} with unknown routing (addresses in several subnets, ipForwarding not reported).") : ".")}"));
        if (graph.Links.Count > 0) sub.Figure(MapLayout.Build(graph, Tr("Network map (logical)"), Tr("Without a router that was read")));
        sub.Note(Tr("Subnets follow from the address and mask of the systems read (Windows also as a VM, ESXi VMkernel, Proxmox, "
                    + "BMC, SNMP devices). Router: a network device with addresses in at least two subnets that does not report that "
                    + "it does not route (ipForwarding); if it reports nothing about this, \"routing unknown\" is shown with it. UPSs, "
                    + "storage systems, and servers and hypervisors with an SNMP service do not count as routers; a Linux server with "
                    + "routing enabled (for example for Docker or VPN), however, does. Every device reports addresses, masks, names "
                    + "and ipForwarding itself, unverified. The VLAN is only derived from the interface name (e.g. \"Vlan10\"), not "
                    + "read. \"Gateway according to systems\": default gateway configured on Windows servers, Proxmox nodes and BMCs, "
                    + "even if the router itself has not been read."));
        if (overlaps.Count > 0)
            sub.Note(Tr($"Overlapping subnets (usually a wrong mask on one system): "
                        + $"{string.Join("; ", overlaps.Select(o => Tr($"{o.Outer} contains {o.Inner}")))}."));
        sub.Table([Tr("Subnet"), Tr("VLAN (derived)"), Tr("Router (interface, address)"), Tr("Gateway according to systems"), Tr("Systems")],
            subnets.Select(s => (IReadOnlyList<string>)
            [
                s.Cidr,
                s.Vlan?.ToString(Texts.Culture) ?? (s.VlanConflict.Count > 0 ? Tr($"conflicting: {string.Join(", ", s.VlanConflict)}") : ""),
                string.Join("; ", s.Gateways.Distinct().Select(g =>
                    $"{g.Router} ({(g.Interface.Length > 0 ? g.Interface + ", " : "")}{g.Address}{(g.RoutingKnown ? "" : Tr("; routing unknown"))})")),
                string.Join(", ", s.ReportedGateways),
                string.Join(", ", s.Systems.Take(MaxSubnetSystemsShown))
                + (s.Systems.Count > MaxSubnetSystemsShown ? Tr($" and {s.Systems.Count - MaxSubnetSystemsShown} more") : ""),
            ]));
    }
}
