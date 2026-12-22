using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Firewalls chapter (API): overview and one section per firewall with notes, interfaces, the complete
/// rule list in order, NAT, VPN, routes, services and administrators. All from the readers' common model.
/// </summary>
public static partial class DocumentBuilder
{
    private static Section? FirewallSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "firewall" && o.Status != CollectStatus.Covered).ToList();
        if (all.Count == 0) return null;
        var read = all.Where(o => o.Data["firewall"] is JsonObject).OrderBy(FirewallName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section("Firewalls");
        section.Paragraph(read.Count == 0
            ? Tr("No firewall could be read through its API (see query notes).")
            : Tr($"{(read.Count == 1 ? Tr("One firewall was") : Tr($"{read.Count} firewalls were"))} read through the API with fixed "
                 + $"read requests. The notes point out anomalies in the configuration; only the operator can judge whether a rule is "
                 + $"intended."));
        if (read.Count > 0)
            section.Table(["Firewall", Tr("Platform"), Tr("Model"), Tr("Serial number"), "Firmware", Tr("Rules"), Tr("Notes")],
                read.Select(o =>
                {
                    var d = o.Data["firewall"]!;
                    var sys = d["system"];
                    return (IReadOnlyList<string>)
                    [
                        FirewallName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(sys, "model") ?? "", Str(sys, "serial") ?? "",
                        Str(sys, "version") ?? "", Rows(d, "rules").Count().ToString(Texts.Culture), Rows(d, "findings").Count().ToString(Texts.Culture),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(FirewallDeviceSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub(Tr("Query notes")).Table(["Firewall", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[FirewallName(o), string.Join("; ", o.Errors.Concat(o.Warnings).Select(Shorten))]));
        return section;
    }

    internal static string FirewallName(CollectorOutput o) => Str(Field(o.Data["firewall"], "system"), "hostname") ?? o.HostName ?? o.Target;

    private static Section FirewallDeviceSection(CollectorOutput o)
    {
        var d = o.Data["firewall"]!;
        var sys = d["system"];
        var settings = d["settings"];
        var s = new Section(FirewallName(o)) { Key = SectionKeys.Output(o) };
        s.KeyValues(
            (Tr("Platform"), $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            (Tr("Address"), $"{o.Target} (Port {Str(d, "port")})"),
            (Tr("Model"), Str(sys, "model")),
            (Tr("Serial number"), Str(sys, "serial")),
            ("Firmware", Str(sys, "version")),
            (Tr("High availability"), Str(sys, "ha")),
            (Tr("License"), Str(sys, "license")),
            (Tr("DNS server"), ListText(settings, "dns")),
            (Tr("NTP server"), ListText(settings, "ntp")),
            (Tr("Log server"), ListText(settings, "syslog")),
            ("SNMPv1/v2c", Field(settings, "snmpV2c") is JsonValue v2 && v2.TryGetValue<bool>(out var on) ? (on ? Tr("configured") : Tr("no community")) : null),
            (Tr("Remote access"), Str(settings, "remoteAccess")),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var findings = Rows(d, "findings").Select(f => f.ToString()).ToList();
        if (findings.Count > 0) s.Sub(Tr("Notes")).Table([Tr("Note")], findings.Select(f => (IReadOnlyList<string>)[f]));

        AddIfFilled(s, Tr("Interfaces"), sub => sub.Table([Tr("Interface"), Tr("Type"), Tr("Address"), "VLAN", Tr("Role"), Tr("State"), Tr("Management"), Tr("Description")],
            Rows(d, "interfaces").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "name") ?? "", Str(i, "type") ?? "", Str(i, "address") ?? "",
                Str(i, "vlan") is { } vlan ? vlan + (Str(i, "parent") is { } parent ? Tr($" on {parent}") : "") : "",
                Str(i, "role") ?? "", Str(i, "status") ?? "", Join(i, "access"), Str(i, "description") ?? "",
            ])));
        AddIfFilled(s, Tr("Zones"), sub => sub.Table(["Zone", Tr("Interfaces")],
            Rows(d, "zones").Select(z => (IReadOnlyList<string>)[Str(z, "name") ?? "", Join(z, "interfaces")])));

        var rules = Rows(d, "rules").ToList();
        if (rules.Count > 0)
        {
            var hasApps = rules.Any(r => r["application"] is JsonArray);
            var hits = d["hitCounts"] is JsonValue h && h.TryGetValue<bool>(out var withHits) && withHits;
            IReadOnlyList<string> header = [Tr("No."), "Name", Tr("Action"), Tr("From"), Tr("To"), Tr("Source"), Tr("Target"), hasApps ? Tr("Service / application") : Tr("Service"), "Log", .. (hits ? [Tr("Hits")] : Array.Empty<string>()), Tr("Comment")];
            s.Sub(Tr("Rules")).Table(header, rules.Select(r => (IReadOnlyList<string>)
            [
                Str(r, "position") ?? "", Str(r, "name") ?? Str(r, "id") ?? "",
                RuleAction(r), Join(r, "from"), Join(r, "to"),
                Join(r, "source") + (Join(r, "users") is { Length: > 0 } users ? Tr($" (users only: {users})") : ""), Join(r, "destination"),
                Join(r, "service") + (hasApps && Join(r, "application") is { Length: > 0 } apps ? " / " + apps : ""),
                Str(r, "logMode") ?? YesNo(r["log"] is JsonValue l && l.TryGetValue<bool>(out var log) ? log : null),
                .. (hits ? [Str(r, "hits") is { } n ? n + (Str(r, "lastHit") is { } last ? Tr($" (last {last})") : "") : ""] : Array.Empty<string>()),
                Shorten(Str(r, "comment") ?? ""),
            ]), caption: Tr("In the order in which the firewall checks them. \"any\": every address, every service or application."));
        }

        AddIfFilled(s, "NAT", sub => sub.Table(["Name", Tr("Kind"), Tr("Interface"), "Original", Tr("Translated"), Tr("Comment")],
            Rows(d, "nat").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(n, "type") ?? "", Str(n, "interface") ?? "", Str(n, "original") ?? "", Str(n, "translated") ?? "",
                Shorten(Str(n, "comment") ?? ""),
            ])));
        AddIfFilled(s, "VPN", sub => sub.Table(["Name", Tr("Kind"), Tr("Remote end"), Tr("Interface"), Tr("Method"), Tr("Networks"), Tr("State")],
            Rows(d, "vpn").Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Str(v, "type") ?? "", Str(v, "remote") ?? "", Str(v, "interface") ?? "",
                string.Join(", ", new[] { Str(v, "ike"), Str(v, "auth"), Str(v, "proposal") }.Where(x => x is not null)),
                Join(v, "networks"), Str(v, "status") ?? "",
            ])));
        AddIfFilled(s, Tr("Static routes"), sub => sub.Table([Tr("Target"), "Gateway", Tr("Interface"), Tr("Distance"), Tr("Active"), Tr("Comment")],
            Rows(d, "routes").Select(r => (IReadOnlyList<string>)
            [
                Str(r, "destination") ?? "", Str(r, "gateway") ?? "", Str(r, "interface") ?? "", Str(r, "distance") ?? "",
                YesNo(r["enabled"] is JsonValue e && e.TryGetValue<bool>(out var en) ? en : null), Shorten(Str(r, "comment") ?? ""),
            ])));
        AddIfFilled(s, Tr("Address objects"), sub => sub.Table(["Name", Tr("Kind"), Tr("Value"), Tr("Comment")],
            Rows(d, "addresses").Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "type") ?? "", Shorten(Str(a, "value") ?? ""), Shorten(Str(a, "comment") ?? "")])));
        AddIfFilled(s, Tr("Service objects"), sub => sub.Table(["Name", Tr("Kind"), "Ports", Tr("Comment")],
            Rows(d, "services").Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "type") ?? "", Shorten(Str(a, "value") ?? ""), Shorten(Str(a, "comment") ?? "")])));
        AddIfFilled(s, Tr("Administrators"), sub => sub.Table(["Name", Tr("Profile"), Tr("Two-factor"), Tr("Logon only from specific addresses")],
            Rows(d, "admins").Select(a => (IReadOnlyList<string>)
            [
                Str(a, "name") ?? "", Str(a, "profile") ?? "",
                YesNo(a["twoFactor"] is JsonValue t && t.TryGetValue<bool>(out var tf) ? tf : null),
                YesNo(a["restricted"] is JsonValue r && r.TryGetValue<bool>(out var re) ? re : null),
            ])));
        return s;
    }

    private static string RuleAction(JsonNode r)
    {
        var action = Str(r, "action") switch { "allow" => Tr("allow"), "deny" => Tr("discard"), "drop" => Tr("discard"), "reject" => Tr("reject"), { } other => other, null => "" };
        return r["enabled"] is JsonValue e && e.TryGetValue<bool>(out var enabled) && !enabled ? Tr($"{action} (disabled)") : action;
    }

    /// <summary>List from the settings; empty means "none" (only if the device delivered the list).</summary>
    private static string? ListText(JsonNode? node, string key) =>
        node?[key] is JsonArray a ? (a.Count == 0 ? Tr("none set") : string.Join(", ", a.Where(x => x is not null).Select(x => x!.ToString()))) : null;
}
