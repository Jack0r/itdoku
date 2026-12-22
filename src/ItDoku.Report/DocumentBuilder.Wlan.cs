using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// WLAN controller chapter (API): overview and one section per controller with notes, sites, SSIDs, networks, RADIUS profiles,
/// devices and administrators. Everything from the readers' common model; clients and passphrases do not exist there.
/// A Cisco 9800 read via the SSH CLI appears here in addition to the network devices chapter; if RESTCONF also reads the same
/// controller, only that source applies (one row per controller). Likewise a Cisco AireOS controller read via SNMP (in addition
/// to the SNMP part of the network devices chapter).
/// </summary>
public static partial class DocumentBuilder
{
    private static Section? WlanSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "wlan" && o.Status != CollectStatus.Covered).ToList();
        var cli = outputs.Where(o => o.Collector is "netcli" or "snmp" && o.Status != CollectStatus.Covered && o.Data["wlan"] is JsonObject).ToList();
        if (all.Count == 0 && cli.Count == 0) return null;
        // One source per controller, RESTCONF before CLI; but if RESTCONF has no SSIDs (e.g. without NACM read permission) and
        // the CLI does, the CLI applies, so that the assessment of the SSIDs is not lost.
        var api = all.Where(o => o.Data["wlan"] is JsonObject).ToList();
        api.RemoveAll(a => !Rows(a.Data["wlan"], "ssids").Any() && cli.Any(c => SameController(a, c) && Rows(c.Data["wlan"], "ssids").Any()));
        var read = api.Concat(cli.Where(c => !api.Any(a => SameController(a, c)))).OrderBy(WlanName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section(Tr("WLAN controllers"));
        section.Paragraph(read.Count == 0
            ? Tr("No WLAN controller could be read via its API (see notes on the query).")
            : Tr($"{(read.Count == 1 ? Tr("One WLAN controller was") : Tr($"{read.Count} WLAN controllers were"))} read with fixed "
                 + $"read requests (API, SSH CLI or SNMP). Passphrases, RADIUS secrets and connected clients are not read or not "
                 + $"included."));
        if (read.Count > 0)
            section.Table(["Controller", Tr("Platform"), "Version", "Sites", "SSIDs", Tr("Devices"), Tr("Notes")],
                read.Select(o =>
                {
                    var d = o.Data["wlan"]!;
                    return (IReadOnlyList<string>)
                    [
                        WlanName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(d["system"], "version") ?? "",
                        Rows(d, "sites").Count().ToString(Texts.Culture), Rows(d, "ssids").Count().ToString(Texts.Culture), Rows(d, "devices").Count().ToString(Texts.Culture),
                        Rows(d, "findings").Count().ToString(Texts.Culture),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(WlanControllerSection(o));

        // For CLI and SNMP only the notes of the WLAN part (the others are listed under network devices).
        var messages = all.Select(o => (Output: o, Texts: o.Errors.Concat(o.Warnings).ToList()))
            .Concat(read.Where(o => o.Collector != "wlan").Select(o => (Output: o,
                Texts: (Field(o.Data["wlan"], "warnings") as JsonArray ?? []).Select(n => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null).OfType<string>().ToList())))
            .Where(m => m.Texts.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["Controller", Tr("Note")],
                messages.Select(m => (IReadOnlyList<string>)[WlanName(m.Output), string.Join("; ", m.Texts.Select(Shorten))]));
        return section;
    }

    /// <summary>
    /// The same controller: a 9800 via RESTCONF with the same address or a shared serial number of a controller chassis. Never
    /// other platforms, so that no other entered controller can push a 9800 out of the chapter.
    /// </summary>
    private static bool SameController(CollectorOutput a, CollectorOutput b)
    {
        if (Str(a.Data["wlan"], "platform") != "cisco-9800") return false;
        if (string.Equals(a.Target, b.Target, StringComparison.OrdinalIgnoreCase)) return true;
        static IEnumerable<string> Serials(CollectorOutput o) =>
            Rows(o.Data["wlan"], "devices").Where(d => Str(d, "type") == "Controller").Select(d => Str(d, "serial")).OfType<string>();
        return Serials(a).Intersect(Serials(b), StringComparer.OrdinalIgnoreCase).Any();
    }

    internal static string WlanName(CollectorOutput o) => Str(Field(o.Data["wlan"], "system"), "hostname") ?? o.HostName ?? o.Target;

    private static Section WlanControllerSection(CollectorOutput o)
    {
        var d = o.Data["wlan"]!;
        var sys = d["system"];
        var s = new Section(WlanName(o)) { Key = SectionKeys.Output(o) };
        var multiSite = Rows(d, "sites").Count() > 1;
        s.KeyValues(
            (Tr("Platform"), $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            (Tr("Address"), $"{o.Target} (Port {Str(d, "port")})"),
            (Tr("Controller type"), Str(sys, "controller")),
            ("Version", Str(sys, "version")),
            (Tr("Read via"), Str(sys, "api")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var findings = Rows(d, "findings").Select(f => f.ToString()).ToList();
        if (findings.Count > 0) s.Sub(Tr("Notes")).Table([Tr("Note")], findings.Select(f => (IReadOnlyList<string>)[f]));

        AddIfFilled(s, "Sites", sub => sub.Table(["Site", Tr("Identifier")],
            Rows(d, "sites").Select(x => (IReadOnlyList<string>)[Str(x, "name") ?? "", Str(x, "reference") ?? ""])));

        IReadOnlyList<string> SiteCol(JsonNode x) => multiSite ? [Str(x, "site") ?? ""] : [];
        IReadOnlyList<string> SiteHead() => multiSite ? ["Site"] : [];

        AddIfFilled(s, "SSIDs", sub => sub.Table([.. SiteHead(), "SSID", Tr("Active"), Tr("Security"), Tr("Network / VLAN"), Tr("Bands"), Tr("Hidden SSID"), Tr("Guest"), Tr("Client isolation"), Tr("RADIUS profile")],
            Rows(d, "ssids").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", YesNo(Bool(x, "enabled")), Str(x, "security") ?? "",
                NetworkText(Str(x, "network"), Str(x, "vlan")), Join(x, "bands"), YesNo(Bool(x, "hidden")), YesNo(Bool(x, "guest")),
                YesNo(Bool(x, "isolation")), Str(x, "radiusProfile") ?? "",
            ])));
        AddIfFilled(s, Tr("Networks and VLANs"), sub => sub.Table([.. SiteHead(), Tr("Network segment"), "VLAN", Tr("Subnet"), Tr("Purpose"), "DHCP", Tr("Active")],
            Rows(d, "networks").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", Str(x, "vlan") ?? "", Str(x, "subnet") ?? "", Str(x, "purpose") ?? "",
                YesNo(Bool(x, "dhcp")), YesNo(Bool(x, "enabled")),
            ])));
        AddIfFilled(s, Tr("RADIUS profiles"), sub => sub.Table([.. SiteHead(), Tr("Profile"), Tr("Authentication"), "Accounting"],
            Rows(d, "radius").Select(x => (IReadOnlyList<string>)[.. SiteCol(x), Str(x, "name") ?? "", Join(x, "servers"), Join(x, "accounting")]),
            caption: Tr("Server addresses and ports only; ITDoku does not read the secrets.")));
        AddIfFilled(s, Tr("Devices"), sub => sub.Table([.. SiteHead(), "Name", Tr("Type"), Tr("Model"), Tr("IP address"), "MAC", "Firmware", Tr("State"), Tr("Radio")],
            Rows(d, "devices").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", Str(x, "type") ?? "", Str(x, "model") ?? "", Str(x, "ip") ?? "", Str(x, "mac") ?? "",
                Str(x, "firmware") is { } fw ? fw + (Bool(x, "updateAvailable") == true ? Tr(" (update available)") : "") : "",
                Str(x, "state") ?? "", Str(x, "radios") ?? "",
            ])));
        if (d["admins"] is JsonArray admins)
            s.Sub(Tr("Administrators")).Table(["Name", Tr("Role")],
                admins.OfType<JsonObject>().Select(x => (IReadOnlyList<string>)[Str(x, "name") ?? "", Str(x, "role") ?? ""]));
        return s;
    }

    private static string NetworkText(string? network, string? vlan) =>
        network is null ? (vlan is null ? "" : $"VLAN {vlan}") : network + (vlan is null ? "" : $" (VLAN {vlan})");

}
