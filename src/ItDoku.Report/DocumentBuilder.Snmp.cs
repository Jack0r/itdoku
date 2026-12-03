using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Netzwerkgeräte (SNMP): je Gerät Eckdaten, Module, Ports, VLANs, Nachbarn, Adressen und Routen.</summary>
public static partial class DocumentBuilder
{
    /// <summary>Routen im Dokument; ein Router mit voller Routingtabelle sprengte es sonst. Alle stehen in den Rohdaten.</summary>
    internal const int MaxRoutesShown = 200;
    /// <summary>Systeme ohne SNMP-Antwort, die namentlich genannt werden.</summary>
    internal const int MaxNoAnswerShown = 100;

    // ifType: Ethernet (6, 62, 69, 117), WLAN (71), Aggregation (161). Alles andere (VLAN-Schnittstellen, Loopback,
    // Tunnel) steht unter „Weitere Schnittstellen“.
    private static readonly HashSet<int> PortTypes = [6, 62, 69, 71, 117, 161];

    private static Section? SnmpSection(IReadOnlyList<CollectorOutput> outputs)
    {
        // USVs und Speichersysteme haben eigene Kapitel; über die API gelesene Speichersysteme (NetApp ohne eigenes SNMP-Profil)
        // stehen dort mit allen Angaben und nicht noch einmal als Netzwerkgerät.
        var storageApi = outputs.Where(o => o.Collector == "storageapi" && (o.Data["storageapi"] is JsonObject || o.Status == CollectStatus.Covered))
            .Select(o => o.Target.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var all = outputs.Where(o => o.Collector == "snmp" && !IsUps(o) && !IsStorage(o) && !storageApi.Contains(o.Target.Trim())).ToList();
        if (all.Count == 0) return null;
        var section = new Section("Netzwerkgeräte (SNMP)");
        var read = all.Where(o => o.Data["snmp"] is JsonObject).OrderBy(SnmpTitle, StringComparer.OrdinalIgnoreCase).ToList();
        var anyOwnChapter = outputs.Any(o => IsUps(o) || IsStorage(o));
        section.Paragraph(read.Count switch
        {
            // Wurden nur USVs oder Speichersysteme gelesen, ist „kein Netzwerkgerät“ kein Fehler.
            0 when anyOwnChapter => "Außer USVs und Speichersystemen (eigene Kapitel) wurde kein Gerät über SNMP gelesen.",
            0 => "Kein Netzwerkgerät konnte über SNMP gelesen werden.",
            1 => "1 Netzwerkgerät über SNMP gelesen.",
            _ => $"{read.Count} Netzwerkgeräte über SNMP gelesen.",
        });
        AddV2cNote(section, read);

        var covered = all.Where(o => o.Status == CollectStatus.Covered).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (covered.Count > 0)
            section.Paragraph($"Weitere Adressen bereits dokumentierter Geräte (gleiche Bridge-MAC, siehe Protokoll): {string.Join(", ", covered)}.");

        // Viele gefundene Systeme haben schlicht kein SNMP: Das ist kein Fehler je System, sondern ein Satz.
        var silent = all.Where(IsSnmpSilent).Select(o => o.HostName ?? o.Target)
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (silent.Count > 0)
            section.Paragraph($"Ohne SNMP-Antwort (kein SNMP, Port 161 gefiltert oder Zugang falsch): {string.Join(", ", silent.Take(MaxNoAnswerShown))}"
                + (silent.Count > MaxNoAnswerShown ? $" und {silent.Count - MaxNoAnswerShown} weitere" : "") + ".");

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
            section.Sub("Hinweise zur Abfrage").Table(["System", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    /// <summary>Übersprungen, weil mit keinem Profil eine Antwort kam (siehe SnmpCollector.IsAbsent).</summary>
    private static bool IsSnmpSilent(CollectorOutput o) =>
        o.Status == CollectStatus.Skipped && o.Data["snmp"] is null && o.Errors.Count > 0
        && o.Errors.All(e => e.Contains(SnmpTexts.NoAnswer, StringComparison.Ordinal));

    /// <summary>Sicherheitshinweis für Geräte, die nur über SNMPv2c lesbar waren (Netzwerk- und USV-Kapitel).</summary>
    private static void AddV2cNote(Section section, IEnumerable<CollectorOutput> read)
    {
        var v2c = read.Where(o => Str(o.Data["snmp"], "version") == "v2c").Select(SnmpTitle).ToList();
        if (v2c.Count > 0)
            section.Note($"Über SNMPv2c gelesen (unverschlüsselt, Community im Klartext): {string.Join(", ", v2c)}. Empfehlung: SNMPv3 mit authPriv einrichten.");
    }

    internal static string SnmpTitle(CollectorOutput o) => Str(o.Data["snmp"]?["system"], "name") ?? o.HostName ?? o.Target;

    private static void AddSnmpDevice(Section s, CollectorOutput o)
    {
        var snmp = o.Data["snmp"]!;
        var sys = snmp["system"];
        var chassis = Rows(snmp, "entities").Where(e => Str(e, "class") == "chassis").ToList();
        var first = chassis.FirstOrDefault();
        var budget = Rows(snmp, "poeBudget").ToList();
        // Herstellerprofil: Eckdaten aus Herstellerobjekten gehen vor (Profile nennen sie nur, wo die ENTITY-MIB nichts
        // oder nur Allgemeines liefert).
        var profile = snmp["profile"];
        var problems = Rows(profile, "deviceProblems").Select(p => $"Gerät meldet: {p}").ToList();
        if (problems.Count > 0) s.Note(string.Join(" ", problems.Select(h => h.EndsWith('.') ? h : h + ".")));
        s.KeyValues(
            ("Hersteller", Str(sys, "vendor") ?? Str(profile, "vendor")),
            ("Modell", Str(profile, "model") ?? Str(first, "model") ?? Str(first, "description")),
            ("Seriennummer", Str(profile, "serial") ?? (chassis.Count > 1
                ? string.Join(", ", chassis.Select(c => Str(c, "serial")).Where(x => x is not null)) is { Length: > 0 } serials ? serials : null
                : Str(first, "serial"))),
            ("Software", Str(profile, "firmware") ?? Str(first, "software") ?? Str(first, "firmware")),
            ("Geräteprofil", profile is not null ? Str(profile, "name")
                : Bool(snmp, "profileMissing") == true ? "Profil fehlt (nur Standard-MIBs gelesen)" : null),
            ("Beschreibung", Str(sys, "description")),
            ("Standort", Str(sys, "location")),
            ("Kontakt", Str(sys, "contact")),
            // sysUpTime ist ein 32-Bit-Zähler in Hundertstelsekunden und beginnt nach gut 497 Tagen wieder bei 0.
            ("Laufzeit", Num(sys, "uptimeSeconds") is { } up ? $"{Math.Floor(up / 86400).ToString("0", De)} Tage (Zähler läuft nach 497 Tagen über)" : null),
            ("Bridge-MAC", Str(sys, "bridgeMac")),
            ("PoE-Leistung", budget.Count == 0 ? null : string.Join(", ", budget.Select(b => $"{Num(b, "consumptionW")?.ToString("0", De) ?? "?"} W von {Num(b, "powerW")?.ToString("0", De) ?? "?"} W"))),
            ("Gelesen über", $"{o.Target} (SNMP{Str(snmp, "version")})"),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var ports = Rows(snmp, "ports").ToList();
        var byIndex = ports.Where(p => Num(p, "ifIndex") is not null).GroupBy(p => (int)Num(p, "ifIndex")!.Value).ToDictionary(g => g.Key, g => g.First());
        string PortName(JsonNode? node, string key) =>
            Num(node, key) is { } i && byIndex.TryGetValue((int)i, out var p) ? Str(p, "name") ?? i.ToString("0", De) : "";

        AddIfFilled(s, "Herstellerwerte", sub =>
        {
            var values = Rows(profile, "values").Select(v => (Str(v, "label") ?? "", Str(v, "value"))).ToArray();
            if (values.Length > 0) sub.KeyValues(values);
            foreach (var table in Rows(profile, "tables"))
                AddIfFilled(sub, Str(table, "title") ?? "Tabelle", t => t.Table(Rows(table, "columns").Select(c => c.ToString()).ToList(),
                    Rows(table, "rows").Select(r => (IReadOnlyList<string>)Rows(r, "cells").Select(c => c.ToString()).ToList())));
        });

        AddHostStorage(s, snmp);

        AddIfFilled(s, "Module", sub => sub.Table(["Art", "Name", "Modell", "Seriennummer", "Software/Firmware"],
            Rows(snmp, "entities").Select(e => (IReadOnlyList<string>)
            [
                EntityClassText(Str(e, "class")), Str(e, "name") ?? Str(e, "description") ?? "", Str(e, "model") ?? "", Str(e, "serial") ?? "",
                string.Join(" / ", new[] { Str(e, "software"), Str(e, "firmware") }.Where(x => !string.IsNullOrEmpty(x)).Distinct()),
            ])));

        var physical = ports.Where(p => Num(p, "type") is not { } t || PortTypes.Contains((int)t)).ToList();
        AddIfFilled(s, "Ports", sub =>
        {
            var up = physical.Count(p => Str(p, "oper") == "up");
            if (physical.Count > 0) sub.Paragraph($"{physical.Count} Ports, davon {up} mit Link.");
            sub.Table(["Port", "Beschreibung", "Status", "Geschw.", "VLAN", "LAG", "PoE", "MACs", "Nachbar"],
                physical.Select(p => (IReadOnlyList<string>)
                [
                    Str(p, "name") ?? "", Str(p, "alias") ?? "", PortState(p), Str(p, "oper") == "up" ? SpeedText(Num(p, "speedMbps")) : "",
                    VlanText(p), Num(p, "lag") is not null ? PortName(p, "lag") : Rows(p, "lagMembers").Any() ? "Aggregation" : "",
                    PoeText(p), Num(p, "macCount")?.ToString("0", De) ?? "", Join(p, "neighbors", "; "),
                ]));
        });

        var others = ports.Except(physical).ToList();
        var addresses = Rows(snmp, "addresses").ToList();
        AddIfFilled(s, "Weitere Schnittstellen", sub => sub.Table(["Schnittstelle", "Beschreibung", "Status", "IP-Adressen"],
            others.Select(p => (IReadOnlyList<string>)
            [
                Str(p, "name") ?? "", Str(p, "alias") ?? "", PortState(p),
                string.Join(", ", addresses.Where(a => Num(a, "ifIndex") == Num(p, "ifIndex")).Select(a => $"{Str(a, "address")}/{Str(a, "mask")}")),
            ])));

        AddIfFilled(s, "VLANs", sub => sub.Table(["VLAN", "Name", "Ports untagged", "Ports tagged"],
            Rows(snmp, "vlans").Select(v => (IReadOnlyList<string>)
            [
                Num(v, "id")?.ToString("0", De) ?? "", Str(v, "name") ?? "", Num(v, "untaggedPorts")?.ToString("0", De) ?? "",
                Num(v, "taggedPorts")?.ToString("0", De) ?? "",
            ])));

        AddIfFilled(s, "Nachbarn (LLDP/CDP)", sub => sub.Table(["Lokaler Port", "Protokoll", "Nachbar", "Port am Nachbarn", "Adresse", "Beschreibung"],
            Rows(snmp, "neighbors").Select(n => (IReadOnlyList<string>)
            [
                Str(n, "localPort") ?? "", Str(n, "protocol") ?? "", Str(n, "name") ?? Str(n, "chassisId") ?? "", Str(n, "port") ?? "",
                Str(n, "address") ?? "", ShortText(Str(n, "description"), 160),
            ])));

        AddIfFilled(s, "IP-Adressen", sub => sub.Table(["Adresse", "Maske", "Schnittstelle"],
            addresses.Select(a => (IReadOnlyList<string>)[Str(a, "address") ?? "", Str(a, "mask") ?? "", PortName(a, "ifIndex")])));

        var routes = Rows(snmp, "routes").ToList();
        AddIfFilled(s, "Routen", sub =>
        {
            if (routes.Count > MaxRoutesShown)
                sub.Note($"{routes.Count} Routen; hier die ersten {MaxRoutesShown}, alle in den Rohdaten.");
            sub.Table(["Ziel", "Maske", "Nächster Hop", "Schnittstelle", "Herkunft"],
                routes.Take(MaxRoutesShown).Select(r => (IReadOnlyList<string>)
                [
                    Str(r, "destination") ?? "", Str(r, "mask") ?? "", Str(r, "nextHop") ?? "", PortName(r, "ifIndex"), RouteProtocolText(Str(r, "protocol")),
                ]));
        });

        var macs = Rows(snmp, "macTable").Count();
        var arp = Rows(snmp, "arp").Count();
        if (macs + arp > 0)
            s.Paragraph($"MAC-Tabelle: {macs} Einträge, ARP-Tabelle: {arp} Einträge (in den Rohdaten, Grundlage für die Netzwerkkarte).");
    }

    private static string EntityClassText(string? c) => c switch
    {
        "chassis" => "Gehäuse",
        "stack" => "Stack",
        "module" => "Modul",
        "powerSupply" => "Netzteil",
        "fan" => "Lüfter",
        _ => c ?? "",
    };

    private static string PortState(JsonNode p) => (Str(p, "admin"), Str(p, "oper")) switch
    {
        ("down", _) => "deaktiviert",
        (_, "up") => "Link",
        (_, "down" or "lowerLayerDown" or "notPresent") => "kein Link",
        (_, var oper) => oper ?? "",
    };

    private static string SpeedText(decimal? mbps) => mbps switch
    {
        null or 0 => "",
        >= 1000 => (mbps.Value / 1000).ToString("0.#", De) + " Gbit/s",
        _ => mbps.Value.ToString("0", De) + " Mbit/s",
    };

    /// <summary>„U 10“ für untagged, „T 20–29, 40“ für tagged, „PVID 1“ nur, wenn sie vom untagged VLAN abweicht.</summary>
    private static string VlanText(JsonNode p)
    {
        var untagged = VlanIds(p, "untaggedVlans");
        var tagged = VlanIds(p, "taggedVlans");
        var parts = new List<string>();
        if (untagged.Count > 0) parts.Add("U " + Ranges(untagged));
        if (tagged.Count > 0) parts.Add("T " + Ranges(tagged));
        if (Num(p, "pvid") is { } pvid && !untagged.Contains((int)pvid)) parts.Add("PVID " + pvid.ToString("0", De));
        return string.Join(", ", parts);
    }

    /// <summary>Unerwartete Werte (nach Bearbeitung der Rohdaten) überspringen, statt das ganze Dokument abzubrechen.</summary>
    private static List<int> VlanIds(JsonNode p, string key) =>
        Rows(p, key).OfType<JsonValue>().Select(v => v.TryGetValue<int>(out var n) ? n : (int?)null).OfType<int>().Order().ToList();

    /// <summary>Aufeinanderfolgende Nummern zusammenfassen: 1, 2, 3, 5 → „1–3, 5“.</summary>
    internal static string Ranges(IReadOnlyList<int> sorted)
    {
        var parts = new List<string>();
        for (var i = 0; i < sorted.Count; i++)
        {
            var start = sorted[i];
            while (i + 1 < sorted.Count && sorted[i + 1] == sorted[i] + 1) i++;
            parts.Add(sorted[i] == start ? start.ToString(De) : $"{start.ToString(De)}–{sorted[i].ToString(De)}");
        }
        return string.Join(", ", parts);
    }

    private static string PoeText(JsonNode p) => Str(p, "poe") switch
    {
        null => "",
        "deliveringPower" => Num(p, "poeClass") is { } c ? $"an (Klasse {c.ToString("0", De)})" : "an",
        "searching" => "bereit",
        "disabled" => "aus",
        "fault" or "otherFault" => "Fehler",
        var other => other,
    };

    private static string RouteProtocolText(string? protocol) => protocol switch
    {
        "local" => "direkt",
        "static" => "statisch",
        "ospf" => "OSPF",
        "bgp" => "BGP",
        "rip" => "RIP",
        "isis" => "IS-IS",
        "other" => "andere",
        _ => protocol ?? "",
    };

    private static string ShortText(string? text, int max) => text is { Length: > 0 } t && t.Length > max ? t[..max] + "…" : text ?? "";
}
