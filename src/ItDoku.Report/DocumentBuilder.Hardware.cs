using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kapitel Server-Hardware, aus Redfish am BMC.</summary>
public static partial class DocumentBuilder
{
    private static Section? HardwareSection(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<CollectorOutput> windows)
    {
        var all = outputs.Where(o => o.Collector == "redfish").ToList();
        if (all.Count == 0) return null;
        var section = new Section("Server-Hardware");
        var read = all.Where(o => o.Data["redfish"] is not null)
            .SelectMany(o => Rows(o.Data["redfish"], "systems").Select(sys => (Output: o, System: sys)))
            .OrderBy(x => SystemTitle(x.System), StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (read.Count == 0)
            section.Paragraph(all.Any(o => o.Data["redfish"] is not null)
                ? "Die gelesenen Management-Boards melden keine Server (siehe Hinweise zur Abfrage)."
                : "Die Server-Hardware konnte an keinem BMC gelesen werden.");
        else
        {
            section.Paragraph(read.Count == 1
                ? "1 Server wurde über sein Management-Board (BMC, Redfish) gelesen."
                : $"{read.Count} Server wurden über ihr Management-Board (BMC, Redfish) gelesen.");
            section.Table(["Server", "Seriennummer", "BIOS", "BMC-Firmware", "Zustand", "Betriebssystem"],
                read.Select(x => (IReadOnlyList<string>)
                [
                    SystemTitle(x.System), Serial(x.System), Str(x.System, "biosVersion") ?? "",
                    Str(Rows(x.Output.Data["redfish"], "managers").FirstOrDefault(), "firmwareVersion") ?? "",
                    HealthText(Str(x.System, "healthRollup") ?? Str(x.System, "health")), OperatingSystem(x.System, windows) ?? "",
                ]));
        }
        foreach (var (o, sys) in read)
        {
            var sub = section.Sub(SystemTitle(sys) + (Serial(sys) is { Length: > 0 } sn ? $" ({sn})" : ""));
            sub.Key ??= SectionKeys.Output(o);
            AddHardwareServer(sub, o, sys, windows);
        }

        var messages = all.Where(o => o.Errors.Count + o.Warnings.Count > 0).ToList();
        if (messages.Count > 0)
            section.Sub("Hinweise zur Abfrage").Table(["BMC", "Hinweis"],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    internal static string SystemTitle(JsonNode sys) =>
        string.Join(" ", new[] { Str(sys, "manufacturer"), Str(sys, "model") }.Where(x => !string.IsNullOrWhiteSpace(x))) is { Length: > 0 } t
            ? t
            : Str(sys, "name") ?? Str(sys, "id") ?? "Server";

    /// <summary>Dell: der Service-Tag ist die Seriennummer, die der Support verlangt.</summary>
    internal static string Serial(JsonNode sys) => Str(sys, "serviceTag") ?? Str(sys, "serialNumber") ?? "";

    /// <summary>Zuordnung über die Seriennummer, die Windows aus dem BIOS liest.</summary>
    private static string? OperatingSystem(JsonNode sys, IReadOnlyList<CollectorOutput> windows)
    {
        // Ältere iDRAC ohne Dell-OEM-Teil: Dort ist SerialNumber die Platinennummer, der Service-Tag steht im SKU.
        var dellSku = (Str(sys, "manufacturer") ?? "").Contains("Dell", StringComparison.OrdinalIgnoreCase) ? Str(sys, "sku") : null;
        var serials = new[] { Str(sys, "serialNumber"), Str(sys, "serviceTag"), dellSku }.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x!.Trim()).ToList();
        if (serials.Count == 0) return null;
        var match = windows.Where(w => Str(w.Data["bios"], "SerialNumber")?.Trim() is { Length: > 0 } s && serials.Contains(s, StringComparer.OrdinalIgnoreCase))
            .Select(Name).ToList();
        return match.Count > 0 ? string.Join(", ", match) : null;
    }

    private static void AddHardwareServer(Section s, CollectorOutput o, JsonNode sys, IReadOnlyList<CollectorOutput> windows)
    {
        var rf = o.Data["redfish"]!;
        var manager = Rows(rf, "managers").FirstOrDefault();
        // Bei Blade- und Mehrknoten-Gehäusen nur die Gehäuse dieses Servers; ohne Angabe alle.
        var ids = Rows(sys, "chassisIds").Select(i => i.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var chassis = Rows(rf, "chassis").Where(c => ids.Count == 0 || ids.Contains(Str(c, "id") ?? "")).ToList();
        var systems = Rows(rf, "systems").ToList();
        var firstOfBmc = systems.Count == 0 || ReferenceEquals(systems[0], sys);
        var main = chassis.FirstOrDefault(c => Rows(c, "powerSupplies").Any() || Rows(c, "temperatures").Any()) ?? chassis.FirstOrDefault();
        var placement = Field(main, "placement");
        s.KeyValues(
            ("Hersteller / Modell", SystemTitle(sys)),
            ("Seriennummer", Str(sys, "serialNumber")),
            ("Service-Tag", Str(sys, "serviceTag")),
            ("Express Service Code", Str(sys, "expressServiceCode")),
            ("SKU / Produktnummer", Str(sys, "sku")),
            ("Inventarnummer", Str(sys, "assetTag") ?? Str(main, "assetTag")),
            ("BIOS", Str(sys, "biosVersion")),
            ("BMC", string.Join(" ", new[] { Str(manager, "model"), Str(manager, "firmwareVersion") is { } fw ? $"Firmware {fw}" : null }.Where(x => x is not null))),
            ("BMC-Adresse", o.HostName ?? o.Target),
            ("Zustand", HealthText(Str(sys, "healthRollup") ?? Str(sys, "health"))),
            ("Stromzustand", Str(sys, "powerState") switch { "On" => "eingeschaltet", "Off" => "ausgeschaltet", var p => p }),
            ("Prozessoren", Num(sys, "processorCount") is { } n ? $"{n:0} × {Str(sys, "processorModel")}".Trim() : null),
            ("Arbeitsspeicher", Num(sys, "memoryGiB") is { } gib ? Bytes(gib * 1024 * 1024 * 1024) : null),
            ("Standort", placement is null ? null : string.Join(", ", new[]
            {
                Str(placement, "room") is { } room ? $"Raum {room}" : null, Str(placement, "row") is { } row ? $"Reihe {row}" : null,
                Str(placement, "rack") is { } rack ? $"Rack {rack}" : null, Str(placement, "rackOffset") is { } u ? $"Höheneinheit {u}" : null,
            }.Where(x => x is not null))),
            ("Leistungsaufnahme", Num(main, "powerConsumedWatts") is { } w ? $"{w:0} W" : null),
            ("Betriebssystem", OperatingSystem(sys, windows)),
            ("Gelesen über", Str(rf["service"], "redfishVersion") is { } v ? $"Redfish {v}" : "Redfish"),
            ("Abgefragt", DateTimeText(o.CollectedAt)));

        var faulty = Faulty(sys, chassis, manager).ToList();
        if (faulty.Count > 0) s.Note($"Komponenten mit Warnung oder Fehler: {string.Join(", ", faulty)}.");

        AddProcessorsAndMemory(s, sys);
        AddIfFilled(s, "Speicher", sub => AddStorage(sub, sys));
        AddIfFilled(s, "Stromversorgung und Kühlung", sub =>
        {
            if (!NotRead(sub, rf, "chassis")) AddPowerAndCooling(sub, chassis);
        });
        AddIfFilled(s, "Netzwerk", sub => AddHardwareNetwork(sub, sys, rf));
        // Firmware und Protokolle gehören dem BMC: bei mehreren Servern an einem BMC nur einmal.
        if (firstOfBmc)
        {
            AddIfFilled(s, "Firmware", sub => AddFirmware(sub, rf));
            AddIfFilled(s, "Ereignisprotokoll", sub => AddHardwareEvents(sub, rf));
        }
        else
            s.Note($"Firmware und Ereignisprotokoll des BMC stehen beim ersten Server dieses BMC ({SystemTitle(systems[0])}).");
    }

    /// <summary>Unterabschnitt nur, wenn er Inhalt bekommt (leere Tabellen entfallen, die Überschrift sonst nicht).</summary>
    private static void AddIfFilled(Section parent, string title, Action<Section> fill)
    {
        var sub = new Section(title);
        fill(sub);
        if (sub.Blocks.Count > 0 || sub.Subsections.Count > 0) parent.Subsections.Add(sub);
    }

    private static IEnumerable<string> Faulty(JsonNode sys, List<JsonNode> chassis, JsonNode? manager)
    {
        IEnumerable<(string Name, JsonNode Node)> parts = Rows(sys, "processors").Select(p => (Str(p, "socket") ?? "CPU", p))
            .Concat(Rows(sys, "memory").Select(m => (Str(m, "slot") ?? "DIMM", m)))
            .Concat(Rows(sys, "storage").SelectMany(st => Rows(st, "controllers").Concat(Rows(st, "drives")).Concat(Rows(st, "volumes")))
                .Select(x => (Str(x, "name") ?? "Speicher", x)))
            .Concat(chassis.SelectMany(c => Rows(c, "powerSupplies").Concat(Rows(c, "fans")).Concat(Rows(c, "temperatures")))
                .Select(x => (Str(x, "name") ?? "Gehäuse", x)));
        if (manager is not null) parts = parts.Append(("BMC", manager));
        return parts.Where(p => IsBad(Str(p.Node, "health")) || Bool(p.Node, "failurePredicted") == true)
            .Select(p => $"{p.Name} ({(Bool(p.Node, "failurePredicted") == true ? "Ausfall vorhergesagt" : HealthText(Str(p.Node, "health")))})")
            .Distinct();
    }

    private static void AddProcessorsAndMemory(Section s, JsonNode sys) => AddIfFilled(s, "Prozessoren und Arbeitsspeicher", cpu =>
    {
        if (sys["processors"] is null) cpu.Note($"Prozessoren: {NotReadText}");
        cpu.Table(["Sockel", "Modell", "Kerne / Threads", "Max. Takt", "Zustand"],
            Rows(sys, "processors").Select(p => (IReadOnlyList<string>)
            [
                Str(p, "socket") ?? "", Str(p, "model") ?? "",
                $"{Str(p, "cores")} / {Str(p, "threads")}".Trim(' ', '/'), Num(p, "maxSpeedMHz") is { } mhz ? $"{mhz:0} MHz" : "", HealthText(Str(p, "health")),
            ]), "Prozessoren");
        if (sys["memory"] is null) cpu.Note($"Arbeitsspeicher: {NotReadText}");
        var dimms = Rows(sys, "memory").ToList();
        cpu.Table(["Steckplatz", "Größe", "Typ", "Takt", "Hersteller", "Teilenummer", "Seriennummer", "Zustand"],
            dimms.Select(m => (IReadOnlyList<string>)
            [
                Str(m, "slot") ?? "", Num(m, "capacityMiB") is { } mib ? Bytes(mib * 1024 * 1024) : "",
                string.Join(" ", new[] { Str(m, "type"), Str(m, "moduleType") }.Where(x => x is not null)),
                Num(m, "speedMHz") is { } mhz ? $"{mhz:0} MHz" : "", Str(m, "manufacturer") ?? "", Str(m, "partNumber") ?? "", Str(m, "serialNumber") ?? "",
                HealthText(Str(m, "health")),
            ]), $"Arbeitsspeicher ({dimms.Count} Module)");
    });

    private static void AddStorage(Section s, JsonNode sys)
    {
        if (NotRead(s, sys, "storage")) return;
        var storage = Rows(sys, "storage").ToList();
        if (storage.Count == 0)
        {
            s.Paragraph("Keine Speicher-Controller über den Redfish-Standard gemeldet (bei manchen Herstellern nur über eigene Erweiterungen sichtbar).");
            return;
        }
        s.Table(["Controller", "Modell", "Firmware", "Cache", "Zustand"],
            storage.SelectMany(st => Rows(st, "controllers").Select(c => (IReadOnlyList<string>)
            [
                Str(c, "name") ?? Str(st, "name") ?? "", string.Join(" ", new[] { Str(c, "manufacturer"), Str(c, "model") }.Where(x => x is not null)),
                Str(c, "firmwareVersion") ?? "", Num(c, "cacheMiB") is { } mib ? Bytes(mib * 1024 * 1024) : "", HealthText(Str(c, "health")),
            ])), "Controller");
        var drives = storage.SelectMany(st => Rows(st, "drives")).ToList();
        s.Table(["Laufwerk", "Modell", "Seriennummer", "Größe", "Art", "Lebensdauer übrig", "Zustand"],
            drives.Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Str(d, "model") ?? "", Str(d, "serialNumber") ?? "", Bytes(Num(d, "capacityBytes")),
                string.Join(" ", new[] { Str(d, "mediaType"), Str(d, "protocol") }.Where(x => x is not null)) + (Str(d, "hotspare") is { } hs and not "None" ? " (Hotspare)" : ""),
                Num(d, "lifeLeftPercent") is { } life ? $"{life:0} %" : "",
                Bool(d, "failurePredicted") == true ? "Ausfall vorhergesagt" : HealthText(Str(d, "health")),
            ]), $"Laufwerke ({drives.Count})");
        s.Table(["Volume", "RAID", "Größe", "Verschlüsselt", "Zustand"],
            storage.SelectMany(st => Rows(st, "volumes")).Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Str(v, "raidType") ?? "", Bytes(Num(v, "capacityBytes")), YesNo(Bool(v, "encrypted")), HealthText(Str(v, "health")),
            ]), "Logische Laufwerke (Volumes)");
    }

    private static void AddPowerAndCooling(Section power, List<JsonNode> chassis)
    {
        var psus = chassis.SelectMany(c => Rows(c, "powerSupplies")).ToList();
        power.Table(["Netzteil", "Modell", "Seriennummer", "Leistung", "Firmware", "Zustand"],
            psus.Select(p => (IReadOnlyList<string>)
            [
                Str(p, "name") ?? "", Str(p, "model") ?? "", Str(p, "serialNumber") ?? "", Num(p, "capacityWatts") is { } w ? $"{w:0} W" : "",
                Str(p, "firmwareVersion") ?? "",
                HealthText(Str(p, "health")) + (p["conditions"] is JsonArray { Count: > 0 } ? $" ({Join(p, "conditions", "; ")})" : ""),
            ]), "Netzteile");
        if (psus.Count == 1) power.Note("Nur ein Netzteil gemeldet: Die Stromversorgung ist nicht redundant.");
        power.Table(["Lüfter", "Drehzahl", "Zustand"],
            chassis.SelectMany(c => Rows(c, "fans")).Select(f => (IReadOnlyList<string>)
            [
                Str(f, "name") ?? "",
                Num(f, "reading") is { } r ? (Str(f, "unit") is "Percent" ? $"{r:0} %" : $"{r:0} U/min") : "",
                HealthText(Str(f, "health")),
            ]), "Lüfter");
        var temps = chassis.SelectMany(c => Rows(c, "temperatures")).ToList();
        power.Table(["Sensor", "Temperatur", "Kritisch ab", "Zustand"],
            temps.Select(t => (IReadOnlyList<string>)
            [
                Str(t, "name") ?? "", Celsius(Num(t, "celsius")), Celsius(Num(t, "upperCritical")), HealthText(Str(t, "health")),
            ]), "Temperaturen");
        var hot = temps.Where(t => Num(t, "celsius") is { } c && Num(t, "upperCritical") is { } max && c >= max).Select(t => Str(t, "name")).ToList();
        if (hot.Count > 0) power.Note($"Temperatur an oder über der kritischen Schwelle: {string.Join(", ", hot)}.");
    }

    private static string Celsius(decimal? c) => c is null ? "" : c.Value.ToString("0.#", De) + " °C";

    private static void AddHardwareNetwork(Section s, JsonNode sys, JsonNode rf)
    {
        var managers = Rows(rf, "managers").ToList();
        if (sys["ethernet"] is null) s.Note($"Netzwerkkarten des Servers: {NotReadText}");
        if (rf["managers"] is null) s.Note($"BMC: {NotReadText}");
        s.Table(["Schnittstelle", "MAC", "Geschwindigkeit", "Verbindung", "IPv4"],
            Rows(sys, "ethernet").Select(n => NicRow(n)), "Netzwerkkarten des Servers");
        s.Table(["Schnittstelle", "MAC", "Geschwindigkeit", "Verbindung", "IPv4", "Name", "VLAN"],
            managers.SelectMany(m => Rows(m, "ethernet")).Select(n => (IReadOnlyList<string>)
            [
                .. NicRow(n), Str(n, "fqdn") ?? Str(n, "hostName") ?? "", Str(n, "vlan") ?? "",
            ]), "Netzwerk des BMC");
    }

    private static IReadOnlyList<string> NicRow(JsonNode n) =>
    [
        Str(n, "description") ?? Str(n, "name") ?? "", Str(n, "mac") ?? "",
        Num(n, "speedMbps") is { } mbps and > 0 ? (mbps >= 1000 ? $"{mbps / 1000:0.#} Gbit/s" : $"{mbps:0} Mbit/s") : "",
        Str(n, "linkStatus") switch { "LinkUp" => "verbunden", "LinkDown" or "NoLink" => "getrennt", var l => l ?? "" },
        string.Join(", ", Rows(n, "ipv4").Select(a => $"{Str(a, "address")}{(Str(a, "origin") is "DHCP" ? " (DHCP)" : "")}")),
    ];

    private static void AddFirmware(Section fw, JsonNode rf)
    {
        if (NotRead(fw, rf, "firmware")) return;
        fw.Table(["Komponente", "Version", "Veröffentlicht", "Zustand"],
            Rows(rf, "firmware").OrderBy(f => Str(f, "name"), StringComparer.OrdinalIgnoreCase).Select(f => (IReadOnlyList<string>)
            [
                Str(f, "name") ?? "", Str(f, "version") ?? "", DateText(Date(f, "releaseDate")), HealthText(Str(f, "health")),
            ]));
    }

    private static void AddHardwareEvents(Section s, JsonNode rf)
    {
        if (NotRead(s, rf, "events")) return;
        var ev = rf["events"];
        var critical = Num(ev, "critical") ?? 0;
        var warning = Num(ev, "warning") ?? 0;
        var truncated = Bool(ev, "truncated") == true;
        s.Paragraph((critical + warning == 0
            ? $"Keine kritischen Meldungen oder Warnungen in den gelesenen Protokollen ({Join(ev, "logs")})."
            : $"{critical:0} kritische Meldungen und {warning:0} Warnungen in den gelesenen Protokollen ({Join(ev, "logs")}).")
            + " Anmelde- und Sitzungsmeldungen sind ausgelassen, soweit erkennbar.");
        if (truncated)
            s.Note("Ein Protokoll war zu groß und wurde nur teilweise gelesen: Zählung und Auswahl beziehen sich auf die gelesenen Einträge, das sind nicht unbedingt die jüngsten.");
        var entries = Rows(ev, "entries").ToList();
        s.Table(["Zeit", "Schwere", "Meldung", "Protokoll"],
            entries.Select(e => (IReadOnlyList<string>)
            [
                DateTimeText(Date(e, "created")), HealthText(Str(e, "severity")), Flatten(Str(e, "message")), Str(e, "log") ?? "",
            ]), critical + warning > entries.Count ? $"Die {entries.Count} jüngsten kritischen Meldungen und Warnungen" : null);
        if (entries.Count > 0) s.Note(UnchangedTextNote("Die Meldungen der Ereignisprotokolle"));
    }

    private static bool IsBad(string? health) => health is not null && !health.Equals("OK", StringComparison.OrdinalIgnoreCase);

    private static string HealthText(string? health) => health switch
    {
        null => "",
        "OK" => "OK",
        "Warning" => "Warnung",
        "Critical" => "kritisch",
        _ => health,
    };
}
