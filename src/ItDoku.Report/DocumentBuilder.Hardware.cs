using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Server hardware chapter, from Redfish on the BMC.</summary>
public static partial class DocumentBuilder
{
    private static Section? HardwareSection(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<CollectorOutput> windows)
    {
        var all = outputs.Where(o => o.Collector == "redfish").ToList();
        if (all.Count == 0) return null;
        var section = new Section(Tr("Server hardware"));
        var read = all.Where(o => o.Data["redfish"] is not null)
            .SelectMany(o => Rows(o.Data["redfish"], "systems").Select(sys => (Output: o, System: sys)))
            .OrderBy(x => SystemTitle(x.System), StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (read.Count == 0)
            section.Paragraph(all.Any(o => o.Data["redfish"] is not null)
                ? Tr("The management boards read report no servers (see query notes).")
                : Tr("The server hardware could not be read on any BMC."));
        else
        {
            section.Paragraph(read.Count == 1
                ? Tr("1 server was read through its management board (BMC, Redfish).")
                : Tr($"{read.Count} servers were read through their management boards (BMC, Redfish)."));
            section.Table(["Server", Tr("Serial number"), "BIOS", Tr("BMC firmware"), Tr("State"), Tr("Operating system")],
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
            section.Sub(Tr("Query notes")).Table(["BMC", Tr("Note")],
                messages.Select(o => (IReadOnlyList<string>)[o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
        return section;
    }

    internal static string SystemTitle(JsonNode sys) =>
        string.Join(" ", new[] { Str(sys, "manufacturer"), Str(sys, "model") }.Where(x => !string.IsNullOrWhiteSpace(x))) is { Length: > 0 } t
            ? t
            : Str(sys, "name") ?? Str(sys, "id") ?? "Server";

    /// <summary>Dell: the service tag is the serial number that support asks for.</summary>
    internal static string Serial(JsonNode sys) => Str(sys, "serviceTag") ?? Str(sys, "serialNumber") ?? "";

    /// <summary>Matching via the serial number that Windows reads from the BIOS.</summary>
    private static string? OperatingSystem(JsonNode sys, IReadOnlyList<CollectorOutput> windows)
    {
        // Older iDRAC without the Dell OEM part: there SerialNumber is the board number, the service tag is in SKU.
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
        // For blade and multi-node enclosures only the chassis of this server; without a specification all of them.
        var ids = Rows(sys, "chassisIds").Select(i => i.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var chassis = Rows(rf, "chassis").Where(c => ids.Count == 0 || ids.Contains(Str(c, "id") ?? "")).ToList();
        var systems = Rows(rf, "systems").ToList();
        var firstOfBmc = systems.Count == 0 || ReferenceEquals(systems[0], sys);
        var main = chassis.FirstOrDefault(c => Rows(c, "powerSupplies").Any() || Rows(c, "temperatures").Any()) ?? chassis.FirstOrDefault();
        var placement = Field(main, "placement");
        s.KeyValues(
            (Tr("Manufacturer / model"), SystemTitle(sys)),
            (Tr("Serial number"), Str(sys, "serialNumber")),
            (Tr("Service tag"), Str(sys, "serviceTag")),
            ("Express Service Code", Str(sys, "expressServiceCode")),
            (Tr("SKU / product number"), Str(sys, "sku")),
            (Tr("Asset tag"), Str(sys, "assetTag") ?? Str(main, "assetTag")),
            ("BIOS", Str(sys, "biosVersion")),
            ("BMC", string.Join(" ", new[] { Str(manager, "model"), Str(manager, "firmwareVersion") is { } fw ? $"Firmware {fw}" : null }.Where(x => x is not null))),
            (Tr("BMC address"), o.HostName ?? o.Target),
            (Tr("State"), HealthText(Str(sys, "healthRollup") ?? Str(sys, "health"))),
            (Tr("Power state"), Str(sys, "powerState") switch { "On" => Tr("powered on"), "Off" => Tr("powered off"), var p => p }),
            (Tr("Processors"), Num(sys, "processorCount") is { } n ? $"{n:0} × {Str(sys, "processorModel")}".Trim() : null),
            (Tr("Memory"), Num(sys, "memoryGiB") is { } gib ? Bytes(gib * 1024 * 1024 * 1024) : null),
            (Tr("Site"), placement is null ? null : string.Join(", ", new[]
            {
                Str(placement, "room") is { } room ? Tr($"Room {room}") : null, Str(placement, "row") is { } row ? Tr($"Row {row}") : null,
                Str(placement, "rack") is { } rack ? Tr($"Rack {rack}") : null, Str(placement, "rackOffset") is { } u ? Tr($"Rack unit {u}") : null,
            }.Where(x => x is not null))),
            (Tr("Power consumption"), Num(main, "powerConsumedWatts") is { } w ? $"{w:0} W" : null),
            (Tr("Operating system"), OperatingSystem(sys, windows)),
            (Tr("Read via"), Str(rf["service"], "redfishVersion") is { } v ? $"Redfish {v}" : "Redfish"),
            (Tr("Queried"), DateTimeText(o.CollectedAt)));

        var faulty = Faulty(sys, chassis, manager).ToList();
        if (faulty.Count > 0) s.Note(Tr($"Components with warning or error: {string.Join(", ", faulty.Select(f => f.Text))}."));

        AddProcessorsAndMemory(s, sys);
        AddIfFilled(s, Tr("Storage"), sub => AddStorage(sub, sys));
        AddIfFilled(s, Tr("Power supply and cooling"), sub =>
        {
            if (!NotRead(sub, rf, "chassis")) AddPowerAndCooling(sub, chassis);
        });
        AddIfFilled(s, Tr("Network"), sub => AddHardwareNetwork(sub, sys, rf));
        // Firmware and logs belong to the BMC: with several servers on one BMC only once.
        if (firstOfBmc)
        {
            AddIfFilled(s, "Firmware", sub => AddFirmware(sub, rf));
            AddIfFilled(s, Tr("Event log"), sub => AddHardwareEvents(sub, rf));
        }
        else
            s.Note(Tr($"The firmware and event log of the BMC are listed with the first server of this BMC ({SystemTitle(systems[0])})."));
    }

    /// <summary>Subsection only if it gets content (empty tables are omitted, the heading otherwise would not be).</summary>
    private static void AddIfFilled(Section parent, string title, Action<Section> fill)
    {
        var sub = new Section(title);
        fill(sub);
        if (sub.Blocks.Count > 0 || sub.Subsections.Count > 0) parent.Subsections.Add(sub);
    }

    /// <summary>Faulty components: text for the reader and key without texts in the language of the run.</summary>
    private static IEnumerable<(string Text, string Key)> Faulty(JsonNode sys, List<JsonNode> chassis, JsonNode? manager)
    {
        IEnumerable<(string? Name, string Kind, JsonNode Node)> parts = Rows(sys, "processors").Select(p => (Str(p, "socket"), "CPU", p))
            .Concat(Rows(sys, "memory").Select(m => (Str(m, "slot"), "DIMM", m)))
            .Concat(Rows(sys, "storage").SelectMany(st => Rows(st, "controllers").Concat(Rows(st, "drives")).Concat(Rows(st, "volumes")))
                .Select(x => (Str(x, "name"), "Storage", x)))
            .Concat(chassis.SelectMany(c => Rows(c, "powerSupplies").Concat(Rows(c, "fans")).Concat(Rows(c, "temperatures")))
                .Select(x => (Str(x, "name"), "Enclosure", x)));
        if (manager is not null) parts = parts.Append(("BMC", "BMC", manager));
        return parts.Where(p => IsBad(Str(p.Node, "health")) || Bool(p.Node, "failurePredicted") == true)
            .Select(p =>
            {
                var predicted = Bool(p.Node, "failurePredicted") == true;
                var health = Str(p.Node, "health");
                var kind = p.Kind switch { "Storage" => Tr("Storage"), "Enclosure" => Tr("Enclosure"), var k => k };
                return ($"{p.Name ?? kind} ({(predicted ? Tr("failure predicted") : HealthText(health))})", $"{p.Name ?? p.Kind} ({(predicted ? "predicted" : health)})");
            })
            .Distinct();
    }

    private static void AddProcessorsAndMemory(Section s, JsonNode sys) => AddIfFilled(s, Tr("Processors and memory"), cpu =>
    {
        if (sys["processors"] is null) cpu.Note(Tr($"Processors: {NotReadText}"));
        cpu.Table([Tr("Socket"), Tr("Model"), Tr("Cores / threads"), Tr("Max. clock speed"), Tr("State")],
            Rows(sys, "processors").Select(p => (IReadOnlyList<string>)
            [
                Str(p, "socket") ?? "", Str(p, "model") ?? "",
                $"{Str(p, "cores")} / {Str(p, "threads")}".Trim(' ', '/'), Num(p, "maxSpeedMHz") is { } mhz ? $"{mhz:0} MHz" : "", HealthText(Str(p, "health")),
            ]), Tr("Processors"));
        if (sys["memory"] is null) cpu.Note(Tr($"Memory: {NotReadText}"));
        var dimms = Rows(sys, "memory").ToList();
        cpu.Table([Tr("Slot"), Tr("Size"), Tr("Type"), Tr("Clock rate"), Tr("Manufacturer"), Tr("Part number"), Tr("Serial number"), Tr("State")],
            dimms.Select(m => (IReadOnlyList<string>)
            [
                Str(m, "slot") ?? "", Num(m, "capacityMiB") is { } mib ? Bytes(mib * 1024 * 1024) : "",
                string.Join(" ", new[] { Str(m, "type"), Str(m, "moduleType") }.Where(x => x is not null)),
                Num(m, "speedMHz") is { } mhz ? $"{mhz:0} MHz" : "", Str(m, "manufacturer") ?? "", Str(m, "partNumber") ?? "", Str(m, "serialNumber") ?? "",
                HealthText(Str(m, "health")),
            ]), Tr($"Memory ({dimms.Count} modules)"));
    });

    private static void AddStorage(Section s, JsonNode sys)
    {
        if (NotRead(s, sys, "storage")) return;
        var storage = Rows(sys, "storage").ToList();
        if (storage.Count == 0)
        {
            s.Paragraph(Tr("No storage controllers reported through the Redfish standard (with some manufacturers only visible "
                           + "through their own extensions)."));
            return;
        }
        s.Table(["Controller", Tr("Model"), "Firmware", "Cache", Tr("State")],
            storage.SelectMany(st => Rows(st, "controllers").Select(c => (IReadOnlyList<string>)
            [
                Str(c, "name") ?? Str(st, "name") ?? "", string.Join(" ", new[] { Str(c, "manufacturer"), Str(c, "model") }.Where(x => x is not null)),
                Str(c, "firmwareVersion") ?? "", Num(c, "cacheMiB") is { } mib ? Bytes(mib * 1024 * 1024) : "", HealthText(Str(c, "health")),
            ])), "Controller");
        var drives = storage.SelectMany(st => Rows(st, "drives")).ToList();
        s.Table([Tr("Drive"), Tr("Model"), Tr("Serial number"), Tr("Size"), Tr("Kind"), Tr("Remaining life"), Tr("State")],
            drives.Select(d => (IReadOnlyList<string>)
            [
                Str(d, "name") ?? "", Str(d, "model") ?? "", Str(d, "serialNumber") ?? "", Bytes(Num(d, "capacityBytes")),
                string.Join(" ", new[] { Str(d, "mediaType"), Str(d, "protocol") }.Where(x => x is not null)) + (Str(d, "hotspare") is { } hs and not "None" ? Tr(" (hot spare)") : ""),
                Num(d, "lifeLeftPercent") is { } life ? Texts.Percent(life) : "",
                Bool(d, "failurePredicted") == true ? Tr("failure predicted") : HealthText(Str(d, "health")),
            ]), Tr($"Drives ({drives.Count})"));
        s.Table(["Volume", "RAID", Tr("Size"), Tr("Encrypted"), Tr("State")],
            storage.SelectMany(st => Rows(st, "volumes")).Select(v => (IReadOnlyList<string>)
            [
                Str(v, "name") ?? "", Str(v, "raidType") ?? "", Bytes(Num(v, "capacityBytes")), YesNo(Bool(v, "encrypted")), HealthText(Str(v, "health")),
            ]), Tr("Logical drives (volumes)"));
    }

    private static void AddPowerAndCooling(Section power, List<JsonNode> chassis)
    {
        var psus = chassis.SelectMany(c => Rows(c, "powerSupplies")).ToList();
        power.Table([Tr("Power supply"), Tr("Model"), Tr("Serial number"), Tr("Power"), "Firmware", Tr("State")],
            psus.Select(p => (IReadOnlyList<string>)
            [
                Str(p, "name") ?? "", Str(p, "model") ?? "", Str(p, "serialNumber") ?? "", Num(p, "capacityWatts") is { } w ? $"{w:0} W" : "",
                Str(p, "firmwareVersion") ?? "",
                HealthText(Str(p, "health")) + (p["conditions"] is JsonArray { Count: > 0 } ? $" ({Join(p, "conditions", "; ")})" : ""),
            ]), Tr("Power supplies"));
        if (psus.Count == 1) power.Note(Tr("Only one power supply unit reported: The power supply is not redundant."));
        power.Table([Tr("Fan"), Tr("Fan speed"), Tr("State")],
            chassis.SelectMany(c => Rows(c, "fans")).Select(f => (IReadOnlyList<string>)
            [
                Str(f, "name") ?? "",
                Num(f, "reading") is { } r ? (Str(f, "unit") is "Percent" ? Texts.Percent(r) : Tr($"{r:0} rpm")) : "",
                HealthText(Str(f, "health")),
            ]), Tr("Fans"));
        var temps = chassis.SelectMany(c => Rows(c, "temperatures")).ToList();
        power.Table(["Sensor", Tr("Temperature"), Tr("Critical from"), Tr("State")],
            temps.Select(t => (IReadOnlyList<string>)
            [
                Str(t, "name") ?? "", Celsius(Num(t, "celsius")), Celsius(Num(t, "upperCritical")), HealthText(Str(t, "health")),
            ]), Tr("Temperatures"));
        var hot = temps.Where(t => Num(t, "celsius") is { } c && Num(t, "upperCritical") is { } max && c >= max).Select(t => Str(t, "name")).ToList();
        if (hot.Count > 0) power.Note(Tr($"Temperature at or above the critical threshold: {string.Join(", ", hot)}."));
    }

    private static string Celsius(decimal? c) => c is null ? "" : c.Value.ToString("0.#", Texts.Culture) + " °C";

    private static void AddHardwareNetwork(Section s, JsonNode sys, JsonNode rf)
    {
        var managers = Rows(rf, "managers").ToList();
        if (sys["ethernet"] is null) s.Note(Tr($"Network cards of the server: {NotReadText}"));
        if (rf["managers"] is null) s.Note($"BMC: {NotReadText}");
        s.Table([Tr("Interface"), "MAC", Tr("Speed"), Tr("Connection"), "IPv4"],
            Rows(sys, "ethernet").Select(n => NicRow(n)), Tr("Network cards of the server"));
        s.Table([Tr("Interface"), "MAC", Tr("Speed"), Tr("Connection"), "IPv4", "Name", "VLAN"],
            managers.SelectMany(m => Rows(m, "ethernet")).Select(n => (IReadOnlyList<string>)
            [
                .. NicRow(n), Str(n, "fqdn") ?? Str(n, "hostName") ?? "", Str(n, "vlan") ?? "",
            ]), Tr("Network of the BMC"));
    }

    private static IReadOnlyList<string> NicRow(JsonNode n) =>
    [
        Str(n, "description") ?? Str(n, "name") ?? "", Str(n, "mac") ?? "",
        Num(n, "speedMbps") is { } mbps and > 0 ? (mbps >= 1000 ? $"{mbps / 1000:0.#} Gbit/s" : $"{mbps:0} Mbit/s") : "",
        Str(n, "linkStatus") switch { "LinkUp" => Tr("connected"), "LinkDown" or "NoLink" => Tr("disconnected"), var l => l ?? "" },
        string.Join(", ", Rows(n, "ipv4").Select(a => $"{Str(a, "address")}{(Str(a, "origin") is "DHCP" ? " (DHCP)" : "")}")),
    ];

    private static void AddFirmware(Section fw, JsonNode rf)
    {
        if (NotRead(fw, rf, "firmware")) return;
        fw.Table([Tr("Component"), "Version", Tr("Released"), Tr("State")],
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
        s.Paragraph(Tr($"{(critical + warning == 0 ? Tr($"No critical messages or warnings in the logs read ({Join(ev, "logs")}).") : Tr($"{critical:0} critical messages and {warning:0} warnings in the logs read ({Join(ev, "logs")})."))} "
                       + $"Logon and session messages are omitted where recognizable."));
        if (truncated)
            s.Note(Tr("One log was too large and was only partially read: the count and selection refer to the entries read, which "
                      + "are not necessarily the most recent ones."));
        var entries = Rows(ev, "entries").ToList();
        s.Table([Tr("Time"), Tr("Severity level"), Tr("Message"), Tr("Log")],
            entries.Select(e => (IReadOnlyList<string>)
            [
                DateTimeText(Date(e, "created")), HealthText(Str(e, "severity")), Flatten(Str(e, "message")), Str(e, "log") ?? "",
            ]), critical + warning > entries.Count ? Tr($"The {entries.Count} most recent critical messages and warnings") : null);
        if (entries.Count > 0) s.Note(UnchangedTextNote(Tr("The event log messages")));
    }

    private static bool IsBad(string? health) => health is not null && !health.Equals("OK", StringComparison.OrdinalIgnoreCase);

    private static string HealthText(string? health) => health switch
    {
        null => "",
        "OK" => "OK",
        "Warning" => Tr("Warning"),
        "Critical" => Tr("critical"),
        _ => health,
    };
}
