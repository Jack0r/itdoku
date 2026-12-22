using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Network devices chapter (SNMP): per device key data, modules, ports, VLANs, neighbours, addresses and
/// routes.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Routes in the document; a router with a full routing table would otherwise blow it up. All are in the raw
    /// data.</summary>
    internal const int MaxRoutesShown = 200;
    /// <summary>Systems without an SNMP response that are named individually.</summary>
    internal const int MaxNoAnswerShown = 100;

    // ifType: Ethernet (6, 62, 69, 117), Wi-Fi (71), aggregation (161). Everything else (VLAN interfaces, loopback,
    // tunnel) is listed under "Other interfaces".
    private static readonly HashSet<int> PortTypes = [6, 62, 69, 71, 117, 161];

    private static Section? SnmpSection(IReadOnlyList<CollectorOutput> outputs)
    {
        // UPSs and storage systems have their own chapters; storage systems read via the API (NetApp without its own SNMP
        // profile)
        // are listed there with all details and not again as a network device.
        var storageApi = outputs.Where(o => o.Collector == "storageapi" && (o.Data["storageapi"] is JsonObject || o.Status == CollectStatus.Covered))
            .Select(o => o.Target.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var all = outputs.Where(o => o.Collector == "snmp" && !IsUps(o) && !IsStorage(o) && !storageApi.Contains(o.Target.Trim())).ToList();
        if (all.Count == 0) return null;
        var section = new Section(Tr("Network devices (SNMP)"));
        var read = all.Where(o => o.Data["snmp"] is JsonObject).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        var anyOwnChapter = outputs.Any(o => IsUps(o) || IsStorage(o));
        section.Paragraph(read.Count switch
        {
            // If only UPSs or storage systems were read, "no network device" is not an error.
            0 when anyOwnChapter => Tr("Apart from UPSs and storage systems (separate chapters), no device was read via SNMP."),
            0 => Tr("No network device could be read via SNMP."),
            1 => Tr("1 network device read via SNMP."),
            _ => Tr($"{read.Count} network devices read via SNMP."),
        });
        AddV2cNote(section, read);

        var covered = all.Where(o => o.Status == CollectStatus.Covered).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (covered.Count > 0)
            section.Paragraph(Tr($"Further addresses of devices already documented (same bridge MAC, see log): "
                                 + $"{string.Join(", ", covered)}."));

        // Many discovered systems simply have no SNMP: that is not an error per system but one sentence.
        var silent = all.Where(IsSnmpSilent).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (silent.Count > 0)
            section.Paragraph(Tr($"No SNMP response (no SNMP, port 161 filtered or wrong credentials): "
                                 + $"{string.Join(", ", silent.Take(MaxNoAnswerShown))}{(silent.Count > MaxNoAnswerShown ? Tr($" and {silent.Count - MaxNoAnswerShown} more") : "")}."));

        var duplicateTitles = read.GroupBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var o in read)
        {
            var title = SnmpTitle(o);
            var sub = section.Sub(duplicateTitles.Contains(title) ? $"{title} ({o.Target})" : title);
            sub.Key = SectionKeys.Output(o);
            AddSnmpDevice(sub, o);
        }

        var messages = all.Where(o => o.Status != CollectStatus.Covered && !IsSnmpSilent(o) && o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["System", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    /// <summary>Skipped because no profile got a response (see SnmpCollector.IsAbsent).</summary>
    private static bool IsSnmpSilent(CollectorOutput o) =>
        o.Status == CollectStatus.Skipped && o.Data["snmp"] is null && o.Errors.Count > 0
        && o.Errors.All(e => e.Contains(SnmpTexts.NoAnswer, StringComparison.Ordinal));

    /// <summary>Security note for devices that were only readable via SNMPv2c (network and UPS chapters).</summary>
    private static void AddV2cNote(Section section, IEnumerable<CollectorOutput> read)
    {
        var v2c = read.Where(o => Str(o.Data["snmp"], "version") == "v2c").Select(SnmpTitle).ToList();
        if (v2c.Count > 0)
            section.Note(Tr($"Read via SNMPv2c (unencrypted, community in plain text): {string.Join(", ", v2c)}. Recommendation: set "
                            + $"up SNMPv3 with authPriv."));
    }

    internal static string SnmpTitle(CollectorOutput o) => Str(Field(o.Data["snmp"], "system"), "name") ?? o.HostName ?? o.Target;

    private static void AddSnmpDevice(Section s, CollectorOutput o)
    {
        var snmp = o.Data["snmp"]!;
        var sys = snmp["system"];
        var chassis = Rows(snmp, "entities").Where(e => Str(e, "class") == "chassis").ToList();
        var first = chassis.FirstOrDefault();
        var budget = Rows(snmp, "poeBudget").ToList();
        // Vendor profile: key data from vendor objects take precedence (profiles only name them where the ENTITY-MIB delivers
        // nothing
        // or only generic information).
        var profile = snmp["profile"];
        var problems = Rows(profile, "deviceProblems").Select(p => Tr($"Device reports: {p}")).ToList();
        if (problems.Count > 0) s.Note(string.Join(" ", problems.Select(h => h.EndsWith('.') ? h : h + ".")));
        s.KeyValues(
            (Tr("Manufacturer"), Str(sys, "vendor") ?? Str(profile, "vendor")),
            (Tr("Model"), Str(profile, "model") ?? Str(first, "model") ?? Str(first, "description")),
            (Tr("Serial number"), Str(profile, "serial") ?? (chassis.Count > 1
                ? string.Join(", ", chassis.Select(c => Str(c, "serial")).Where(x => x is not null)) is { Length: > 0 } serials ? serials : null
                : Str(first, "serial"))),
            ("Software", Str(profile, "firmware") ?? Str(first, "software") ?? Str(first, "firmware")),
            (Tr("Device profile"), profile is not null ? Str(profile, "name")
                : Bool(snmp, "profileMissing") == true ? Tr("Profile missing (only standard MIBs read)") : null),
            (Tr("Description"), Str(sys, "description")),
            (Tr("Site"), Str(sys, "location")),
            (Tr("Contact"), Str(sys, "contact")),
            // sysUpTime is a 32-bit counter in hundredths of a second and restarts at 0 after a good 497 days.
            (Tr("Uptime"), Num(sys, "uptimeSeconds") is { } up ? Tr($"{Math.Floor(up / 86400).ToString("0", Texts.Culture)} days "
                                                                  + $"(counter wraps after 497 days)") : null),
            (Tr("Bridge MAC"), Str(sys, "bridgeMac")),
            (Tr("PoE power"), budget.Count == 0 ? null : string.Join(", ", budget.Select(b => Tr($"{Num(b, "consumptionW")?.ToString("0", Texts.Culture) ?? "?"} "
                                                                         + $"W of {Num(b, "powerW")?.ToString("0", Texts.Culture) ?? "?"} "
                                                                         + $"W")))),
            (Tr("Read via"), $"{o.Target} (SNMP{Str(snmp, "version")})"),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var ports = Rows(snmp, "ports").ToList();
        var byIndex = ports.Where(p => Int(p, "ifIndex") is not null).GroupBy(p => Int(p, "ifIndex")!.Value).ToDictionary(g => g.Key, g => g.First());
        string PortName(JsonNode? node, string key) =>
            Int(node, key) is { } i && byIndex.TryGetValue(i, out var p) ? Str(p, "name") ?? i.ToString("0", Texts.Culture) : "";

        AddIfFilled(s, Tr("Vendor values"), sub =>
        {
            var values = Rows(profile, "values").Select(v => (Str(v, "label") ?? "", Str(v, "value"))).ToArray();
            if (values.Length > 0) sub.KeyValues(values);
            foreach (var table in Rows(profile, "tables"))
                AddIfFilled(sub, Str(table, "title") ?? Tr("Table"), t => t.Table(Rows(table, "columns").Select(c => c.ToString()).ToList(),
                    Rows(table, "rows").Select(r => (IReadOnlyList<string>)Rows(r, "cells").Select(c => c.ToString()).ToList())));
        });

        AddHostStorage(s, snmp);

        AddIfFilled(s, "Module", sub => sub.Table([Tr("Kind"), "Name", Tr("Model"), Tr("Serial number"), "Software/Firmware"],
            Rows(snmp, "entities").Select(e => (IReadOnlyList<string>)
            [
                EntityClassText(Str(e, "class")), Str(e, "name") ?? Str(e, "description") ?? "", Str(e, "model") ?? "", Str(e, "serial") ?? "",
                string.Join(" / ", new[] { Str(e, "software"), Str(e, "firmware") }.Where(x => !string.IsNullOrEmpty(x)).Distinct()),
            ])));

        var physical = ports.Where(p => Int(p, "type") is not { } t || PortTypes.Contains(t)).ToList();
        AddIfFilled(s, "Ports", sub =>
        {
            var up = physical.Count(p => Str(p, "oper") == "up");
            if (physical.Count > 0) sub.Paragraph(Tr($"{physical.Count} ports, of which {up} with link."));
            sub.Table(["Port", Tr("Description"), "Status", Tr("Speed (Mbit/s)"), "VLAN", "LAG", "PoE", "MACs", Tr("Neighbor")],
                physical.Select(p => (IReadOnlyList<string>)
                [
                    Str(p, "name") ?? "", Str(p, "alias") ?? "", PortState(p), Str(p, "oper") == "up" ? SpeedText(Num(p, "speedMbps")) : "",
                    VlanText(p), Num(p, "lag") is not null ? PortName(p, "lag") : Rows(p, "lagMembers").Any() ? "Aggregation" : "",
                    PoeText(p), Num(p, "macCount")?.ToString("0", Texts.Culture) ?? "", Join(p, "neighbors", "; "),
                ]));
        });

        var others = ports.Except(physical).ToList();
        var addresses = Rows(snmp, "addresses").ToList();
        AddIfFilled(s, Tr("Other interfaces"), sub => sub.Table([Tr("Interface"), Tr("Description"), "Status", Tr("IP addresses")],
            others.Select(p => (IReadOnlyList<string>)
            [
                Str(p, "name") ?? "", Str(p, "alias") ?? "", PortState(p),
                string.Join(", ", addresses.Where(a => Num(a, "ifIndex") == Num(p, "ifIndex")).Select(a => $"{Str(a, "address")}/{Str(a, "mask")}")),
            ])));

        AddIfFilled(s, "VLANs", sub => sub.Table(["VLAN", "Name", Tr("Untagged ports"), Tr("Tagged ports")],
            Rows(snmp, "vlans").Select(v => (IReadOnlyList<string>)
            [
                Num(v, "id")?.ToString("0", Texts.Culture) ?? "", Str(v, "name") ?? "", Num(v, "untaggedPorts")?.ToString("0", Texts.Culture) ?? "",
                Num(v, "taggedPorts")?.ToString("0", Texts.Culture) ?? "",
            ])));

        AddIfFilled(s, Tr("Neighbors (LLDP/CDP)"), sub => sub.Table([Tr("Local port"), Tr("Protocol"), Tr("Neighbor"), Tr("Port on neighbor"), Tr("Address"), Tr("Description")],
            Rows(snmp, "neighbors").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "localPort") ?? "", Str(n, "protocol") ?? "", Str(n, "name") ?? Str(n, "chassisId") ?? "", Str(n, "port") ?? "",
                Str(n, "address") ?? "", ShortText(Str(n, "description"), 160),
            ])));

        AddIfFilled(s, Tr("IP addresses"), sub => sub.Table([Tr("Address"), Tr("Mask"), Tr("Interface")],
            addresses.Select(a => (IReadOnlyList<string>)[Str(a, "address") ?? "", Str(a, "mask") ?? "", PortName(a, "ifIndex")])));

        var routes = Rows(snmp, "routes").ToList();
        AddIfFilled(s, Tr("Routes"), sub =>
        {
            if (routes.Count > MaxRoutesShown)
                sub.Note(Tr($"{routes.Count} routes; the first {MaxRoutesShown} are shown here, all are in the raw data."));
            sub.Table([Tr("Target"), Tr("Mask"), Tr("Next hop"), Tr("Interface"), Tr("Origin")],
                routes.Take(MaxRoutesShown).Select(r => (IReadOnlyList<string>)
                [
                    Str(r, "destination") ?? "", Str(r, "mask") ?? "", Str(r, "nextHop") ?? "", PortName(r, "ifIndex"), RouteProtocolText(Str(r, "protocol")),
                ]));
        });

        var macs = Rows(snmp, "macTable").Count();
        var arp = Rows(snmp, "arp").Count();
        if (macs + arp > 0)
            s.Paragraph(Tr($"MAC table: {macs} entries, ARP table: {arp} entries (in the raw data, basis for the network map)."));
    }

    private static string EntityClassText(string? c) => c switch
    {
        "chassis" => Tr("Enclosure"),
        "stack" => "Stack",
        "module" => Tr("Module"),
        "powerSupply" => Tr("Power supply"),
        "fan" => Tr("Fan"),
        _ => c ?? "",
    };

    private static string PortState(JsonNode p) => (Str(p, "admin"), Str(p, "oper")) switch
    {
        ("down", _) => Tr("disabled"),
        (_, "up") => "Link",
        (_, "down" or "lowerLayerDown" or "notPresent") => Tr("no link"),
        (_, var oper) => oper ?? "",
    };

    private static string SpeedText(decimal? mbps) => mbps switch
    {
        null or 0 => "",
        >= 1000 => (mbps.Value / 1000).ToString("0.#", Texts.Culture) + " Gbit/s",
        _ => mbps.Value.ToString("0", Texts.Culture) + " Mbit/s",
    };

    /// <summary>"U 10" for untagged, "T 20–29, 40" for tagged, "PVID 1" only if it differs from the untagged VLAN.</summary>
    private static string VlanText(JsonNode p)
    {
        var untagged = VlanIds(p, "untaggedVlans");
        var tagged = VlanIds(p, "taggedVlans");
        var parts = new List<string>();
        if (untagged.Count > 0) parts.Add("U " + Ranges(untagged));
        if (tagged.Count > 0) parts.Add("T " + Ranges(tagged));
        if (Int(p, "pvid") is { } pvid && !untagged.Contains(pvid)) parts.Add("PVID " + pvid.ToString("0", Texts.Culture));
        return string.Join(", ", parts);
    }

    /// <summary>Skip unexpected values (after editing the raw data) instead of aborting the whole document.</summary>
    private static List<int> VlanIds(JsonNode p, string key) =>
        Rows(p, key).OfType<JsonValue>().Select(v => v.TryGetValue<int>(out var n) ? n : (int?)null).OfType<int>().Order().ToList();

    /// <summary>Combine consecutive numbers: 1, 2, 3, 5 → "1–3, 5".</summary>
    internal static string Ranges(IReadOnlyList<int> sorted)
    {
        var parts = new List<string>();
        for (var i = 0; i < sorted.Count; i++)
        {
            var start = sorted[i];
            while (i + 1 < sorted.Count && sorted[i + 1] == sorted[i] + 1) i++;
            parts.Add(sorted[i] == start ? start.ToString(Texts.Culture) : $"{start.ToString(Texts.Culture)}–{sorted[i].ToString(Texts.Culture)}");
        }
        return string.Join(", ", parts);
    }

    private static string PoeText(JsonNode p) => Str(p, "poe") switch
    {
        null => "",
        "deliveringPower" => Num(p, "poeClass") is { } c ? Tr($"on (class {c.ToString("0", Texts.Culture)})") : Tr("on"),
        "searching" => Tr("ready"),
        "disabled" => Tr("off"),
        "fault" or "otherFault" => Tr("Error"),
        var other => other,
    };

    private static string RouteProtocolText(string? protocol) => protocol switch
    {
        "local" => Tr("direct"),
        "static" => Tr("static"),
        "ospf" => "OSPF",
        "bgp" => "BGP",
        "rip" => "RIP",
        "isis" => "IS-IS",
        "other" => Tr("other"),
        _ => protocol ?? "",
    };

    private static string ShortText(string? text, int max) => TextLimit.Shorten(text ?? "", max);
}
