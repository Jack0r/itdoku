using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Kapitel WLAN-Controller (API): Übersicht und je Controller ein Abschnitt mit Hinweisen, Sites, SSIDs, Netzen, RADIUS-Profilen,
/// Geräten und Administratoren. Alles aus dem gemeinsamen Modell der Leser; Clients und Passphrasen gibt es dort nicht.
/// Ein Cisco 9800, der über die SSH-CLI gelesen wurde, steht hier zusätzlich zum Kapitel Netzwerkgeräte; liest auch RESTCONF
/// denselben Controller, gilt nur diese Quelle (eine Zeile je Controller). Ebenso ein Cisco AireOS-Controller, der über SNMP gelesen
/// wurde (zusätzlich zum SNMP-Teil des Kapitels Netzwerkgeräte).
/// </summary>
public static partial class DocumentBuilder
{
    private static Section? WlanSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var all = outputs.Where(o => o.Collector == "wlan" && o.Status != CollectStatus.Covered).ToList();
        var cli = outputs.Where(o => o.Collector is "netcli" or "snmp" && o.Status != CollectStatus.Covered && o.Data["wlan"] is JsonObject).ToList();
        if (all.Count == 0 && cli.Count == 0) return null;
        // Eine Quelle je Controller, RESTCONF vor CLI; hat RESTCONF aber keine SSIDs (z. B. ohne NACM-Leserecht) und die CLI schon,
        // gilt die CLI, damit die Bewertung der SSIDs nicht verloren geht.
        var api = all.Where(o => o.Data["wlan"] is JsonObject).ToList();
        api.RemoveAll(a => !Rows(a.Data["wlan"], "ssids").Any() && cli.Any(c => SameController(a, c) && Rows(c.Data["wlan"], "ssids").Any()));
        var read = api.Concat(cli.Where(c => !api.Any(a => SameController(a, c)))).OrderBy(WlanName, StringComparer.OrdinalIgnoreCase).ToList();
        var section = new Section("WLAN-Controller");
        section.Paragraph(read.Count == 0
            ? "Kein WLAN-Controller konnte über seine API gelesen werden (siehe Hinweise zur Abfrage)."
            : $"{(read.Count == 1 ? "Ein WLAN-Controller wurde" : $"{read.Count} WLAN-Controller wurden")} mit festen Leseanfragen gelesen (API, SSH-CLI bzw. SNMP). "
              + "Passphrasen, RADIUS-Secrets und verbundene Clients werden nicht gelesen bzw. nicht übernommen.");
        if (read.Count > 0)
            section.Table(["Controller", "Plattform", "Version", "Sites", "SSIDs", "Geräte", "Hinweise"],
                read.Select(o =>
                {
                    var d = o.Data["wlan"]!;
                    return (IReadOnlyList<string>)
                    [
                        WlanName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(d["system"], "version") ?? "",
                        Rows(d, "sites").Count().ToString(De), Rows(d, "ssids").Count().ToString(De), Rows(d, "devices").Count().ToString(De),
                        Rows(d, "findings").Count().ToString(De),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(WlanControllerSection(o));

        // Bei CLI und SNMP nur die Hinweise des WLAN-Teils (die übrigen stehen unter Netzwerkgeräte).
        var messages = all.Select(o => (Output: o, Texts: o.Errors.Concat(o.Warnings).ToList()))
            .Concat(read.Where(o => o.Collector != "wlan").Select(o => (Output: o,
                Texts: (Field(o.Data["wlan"], "warnings") as JsonArray ?? []).Select(n => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null).OfType<string>().ToList())))
            .Where(m => m.Texts.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["Controller", "Hinweis"],
                messages.Select(m => (IReadOnlyList<string>)[WlanName(m.Output), string.Join("; ", m.Texts.Select(Shorten))]));
        return section;
    }

    /// <summary>
    /// Derselbe Controller: ein 9800 über RESTCONF mit gleicher Adresse oder einer gemeinsamen Seriennummer eines Controller-Gehäuses.
    /// Andere Plattformen nie, damit kein anderer eingetragener Controller einen 9800 aus dem Kapitel verdrängen kann.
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
            ("Plattform", $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            ("Adresse", $"{o.Target} (Port {Str(d, "port")})"),
            ("Bauart", Str(sys, "controller")),
            ("Version", Str(sys, "version")),
            ("Gelesen über", Str(sys, "api")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var findings = Rows(d, "findings").Select(f => f.ToString()).ToList();
        if (findings.Count > 0) s.Sub("Hinweise").Table(["Hinweis"], findings.Select(f => (IReadOnlyList<string>)[f]));

        AddIfFilled(s, "Sites", sub => sub.Table(["Site", "Kennung"],
            Rows(d, "sites").Select(x => (IReadOnlyList<string>)[Str(x, "name") ?? "", Str(x, "reference") ?? ""])));

        IReadOnlyList<string> SiteCol(JsonNode x) => multiSite ? [Str(x, "site") ?? ""] : [];
        IReadOnlyList<string> SiteHead() => multiSite ? ["Site"] : [];

        AddIfFilled(s, "SSIDs", sub => sub.Table([.. SiteHead(), "SSID", "Aktiv", "Sicherheit", "Netz / VLAN", "Bänder", "Versteckt", "Gast", "Client-Isolation", "RADIUS-Profil"],
            Rows(d, "ssids").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", YesNo(Bool(x, "enabled")), Str(x, "security") ?? "",
                NetworkText(Str(x, "network"), Str(x, "vlan")), Join(x, "bands"), YesNo(Bool(x, "hidden")), YesNo(Bool(x, "guest")),
                YesNo(Bool(x, "isolation")), Str(x, "radiusProfile") ?? "",
            ])));
        AddIfFilled(s, "Netze und VLANs", sub => sub.Table([.. SiteHead(), "Netz", "VLAN", "Subnetz", "Zweck", "DHCP", "Aktiv"],
            Rows(d, "networks").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", Str(x, "vlan") ?? "", Str(x, "subnet") ?? "", Str(x, "purpose") ?? "",
                YesNo(Bool(x, "dhcp")), YesNo(Bool(x, "enabled")),
            ])));
        AddIfFilled(s, "RADIUS-Profile", sub => sub.Table([.. SiteHead(), "Profil", "Authentifizierung", "Accounting"],
            Rows(d, "radius").Select(x => (IReadOnlyList<string>)[.. SiteCol(x), Str(x, "name") ?? "", Join(x, "servers"), Join(x, "accounting")]),
            caption: "Nur Adressen und Ports der Server; die Secrets liest ITDoku nicht."));
        AddIfFilled(s, "Geräte", sub => sub.Table([.. SiteHead(), "Name", "Typ", "Modell", "IP-Adresse", "MAC", "Firmware", "Zustand", "Funk"],
            Rows(d, "devices").Select(x => (IReadOnlyList<string>)
            [
                .. SiteCol(x), Str(x, "name") ?? "", Str(x, "type") ?? "", Str(x, "model") ?? "", Str(x, "ip") ?? "", Str(x, "mac") ?? "",
                Str(x, "firmware") is { } fw ? fw + (Bool(x, "updateAvailable") == true ? " (Update verfügbar)" : "") : "",
                Str(x, "state") ?? "", Str(x, "radios") ?? "",
            ])));
        if (d["admins"] is JsonArray admins)
            s.Sub("Administratoren").Table(["Name", "Rolle"],
                admins.OfType<JsonObject>().Select(x => (IReadOnlyList<string>)[Str(x, "name") ?? "", Str(x, "role") ?? ""]));
        return s;
    }

    private static string NetworkText(string? network, string? vlan) =>
        network is null ? (vlan is null ? "" : $"VLAN {vlan}") : network + (vlan is null ? "" : $" (VLAN {vlan})");

}
