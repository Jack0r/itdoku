using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>
/// Kapitel Firewalls (API): Übersicht und je Firewall ein Abschnitt mit Hinweisen, Schnittstellen, der vollständigen
/// Regelliste in Reihenfolge, NAT, VPN, Routen, Diensten und Administratoren. Alles aus dem gemeinsamen Modell der Leser.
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
            ? "Keine Firewall konnte über ihre API gelesen werden (siehe Hinweise zur Abfrage)."
            : $"{(read.Count == 1 ? "Eine Firewall wurde" : $"{read.Count} Firewalls wurden")} über ihre API mit festen Leseanfragen gelesen. "
              + "Die Hinweise nennen Auffälliges aus der Konfiguration; ob eine Regel gewollt ist, kann nur der Betreiber beurteilen.");
        if (read.Count > 0)
            section.Table(["Firewall", "Plattform", "Modell", "Seriennummer", "Firmware", "Regeln", "Hinweise"],
                read.Select(o =>
                {
                    var d = o.Data["firewall"]!;
                    var sys = d["system"];
                    return (IReadOnlyList<string>)
                    [
                        FirewallName(o), $"{Str(d, "vendor")} {Str(d, "family")}".Trim(), Str(sys, "model") ?? "", Str(sys, "serial") ?? "",
                        Str(sys, "version") ?? "", Rows(d, "rules").Count().ToString(De), Rows(d, "findings").Count().ToString(De),
                    ];
                }));
        foreach (var o in read) section.Subsections.Add(FirewallDeviceSection(o));

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["Firewall", "Hinweis"],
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
            ("Plattform", $"{Str(d, "vendor")} {Str(d, "family")}".Trim()),
            ("Adresse", $"{o.Target} (Port {Str(d, "port")})"),
            ("Modell", Str(sys, "model")),
            ("Seriennummer", Str(sys, "serial")),
            ("Firmware", Str(sys, "version")),
            ("Hochverfügbarkeit", Str(sys, "ha")),
            ("Lizenz", Str(sys, "license")),
            ("DNS-Server", ListText(settings, "dns")),
            ("NTP-Server", ListText(settings, "ntp")),
            ("Protokollserver", ListText(settings, "syslog")),
            ("SNMPv1/v2c", Field(settings, "snmpV2c") is JsonValue v2 && v2.TryGetValue<bool>(out var on) ? (on ? "konfiguriert" : "keine Community") : null),
            ("Fernzugriff", Str(settings, "remoteAccess")),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var findings = Rows(d, "findings").Select(f => f.ToString()).ToList();
        if (findings.Count > 0) s.Sub("Hinweise").Table(["Hinweis"], findings.Select(f => (IReadOnlyList<string>)[f]));

        AddIfFilled(s, "Schnittstellen", sub => sub.Table(["Schnittstelle", "Typ", "Adresse", "VLAN", "Rolle", "Zustand", "Verwaltung", "Beschreibung"],
            Rows(d, "interfaces").Select(i => (IReadOnlyList<string>)
            [
                Str(i, "name") ?? "", Str(i, "type") ?? "", Str(i, "address") ?? "",
                Str(i, "vlan") is { } vlan ? vlan + (Str(i, "parent") is { } parent ? $" auf {parent}" : "") : "",
                Str(i, "role") ?? "", Str(i, "status") ?? "", Join(i, "access"), Str(i, "description") ?? "",
            ])));
        AddIfFilled(s, "Zonen", sub => sub.Table(["Zone", "Schnittstellen"],
            Rows(d, "zones").Select(z => (IReadOnlyList<string>)[Str(z, "name") ?? "", Join(z, "interfaces")])));

        var rules = Rows(d, "rules").ToList();
        if (rules.Count > 0)
        {
            var hasApps = rules.Any(r => r["application"] is JsonArray);
            var hits = d["hitCounts"] is JsonValue h && h.TryGetValue<bool>(out var withHits) && withHits;
            IReadOnlyList<string> header = ["Nr.", "Name", "Aktion", "Von", "Nach", "Quelle", "Ziel", hasApps ? "Dienst / Anwendung" : "Dienst", "Log", .. (hits ? ["Treffer"] : Array.Empty<string>()), "Kommentar"];
            s.Sub("Regeln").Table(header, rules.Select(r => (IReadOnlyList<string>)
            [
                Str(r, "position") ?? "", Str(r, "name") ?? Str(r, "id") ?? "",
                RuleAction(r), Join(r, "from"), Join(r, "to"),
                Join(r, "source") + (Join(r, "users") is { Length: > 0 } users ? $" (nur Benutzer: {users})" : ""), Join(r, "destination"),
                Join(r, "service") + (hasApps && Join(r, "application") is { Length: > 0 } apps ? " / " + apps : ""),
                Str(r, "logMode") ?? YesNo(r["log"] is JsonValue l && l.TryGetValue<bool>(out var log) ? log : null),
                .. (hits ? [Str(r, "hits") is { } n ? n + (Str(r, "lastHit") is { } last ? $" (zuletzt {last})" : "") : ""] : Array.Empty<string>()),
                Shorten(Str(r, "comment") ?? ""),
            ]), caption: "In der Reihenfolge, in der die Firewall sie prüft. „any“: jede Adresse, jeder Dienst bzw. jede Anwendung.");
        }

        AddIfFilled(s, "NAT", sub => sub.Table(["Name", "Art", "Schnittstelle", "Original", "Umgesetzt", "Kommentar"],
            Rows(d, "nat").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "name") ?? "", Str(n, "type") ?? "", Str(n, "interface") ?? "", Str(n, "original") ?? "", Str(n, "translated") ?? "",
                Shorten(Str(n, "comment") ?? ""),
            ])));
        AddIfFilled(s, "VPN", sub => sub.Table(["Name", "Art", "Gegenstelle", "Schnittstelle", "Verfahren", "Netze", "Zustand"],
            Rows(d, "vpn").Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Str(v, "type") ?? "", Str(v, "remote") ?? "", Str(v, "interface") ?? "",
                string.Join(", ", new[] { Str(v, "ike"), Str(v, "auth"), Str(v, "proposal") }.Where(x => x is not null)),
                Join(v, "networks"), Str(v, "status") ?? "",
            ])));
        AddIfFilled(s, "Statische Routen", sub => sub.Table(["Ziel", "Gateway", "Schnittstelle", "Distanz", "Aktiv", "Kommentar"],
            Rows(d, "routes").Select(r => (IReadOnlyList<string>)
            [
                Str(r, "destination") ?? "", Str(r, "gateway") ?? "", Str(r, "interface") ?? "", Str(r, "distance") ?? "",
                YesNo(r["enabled"] is JsonValue e && e.TryGetValue<bool>(out var en) ? en : null), Shorten(Str(r, "comment") ?? ""),
            ])));
        AddIfFilled(s, "Adressobjekte", sub => sub.Table(["Name", "Art", "Wert", "Kommentar"],
            Rows(d, "addresses").Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "type") ?? "", Shorten(Str(a, "value") ?? ""), Shorten(Str(a, "comment") ?? "")])));
        AddIfFilled(s, "Dienstobjekte", sub => sub.Table(["Name", "Art", "Ports", "Kommentar"],
            Rows(d, "services").Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "type") ?? "", Shorten(Str(a, "value") ?? ""), Shorten(Str(a, "comment") ?? "")])));
        AddIfFilled(s, "Administratoren", sub => sub.Table(["Name", "Profil", "Zwei-Faktor", "Anmeldung nur von bestimmten Adressen"],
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
        var action = Str(r, "action") switch { "allow" => "erlauben", "deny" => "verwerfen", "drop" => "verwerfen", "reject" => "ablehnen", { } other => other, null => "" };
        return r["enabled"] is JsonValue e && e.TryGetValue<bool>(out var enabled) && !enabled ? action + " (deaktiviert)" : action;
    }

    /// <summary>Liste aus den Einstellungen; leer heißt „keiner“ (nur wenn das Gerät die Liste geliefert hat).</summary>
    private static string? ListText(JsonNode? node, string key) =>
        node?[key] is JsonArray a ? (a.Count == 0 ? "keiner" : string.Join(", ", a.Where(x => x is not null).Select(x => x!.ToString()))) : null;
}
