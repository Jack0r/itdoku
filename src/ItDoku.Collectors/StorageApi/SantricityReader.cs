using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// NetApp E-Series/EF-Series und Lenovo ThinkSystem DE über die eingebetteten SANtricity Web Services ins Modell der
/// Speichersysteme: System, Controller, Hardware (Gehäuse, Netzteile, Lüfter, Batterien, Temperatur), Laufwerke, Pools und
/// Volume-Gruppen, Volumes (auch Thin), Hosts mit Host-Gruppen und Ports, Zuordnungen, Verwaltungsanschlüsse mit DNS und NTP,
/// Spiegelung, Snapshot-Gruppen und die vom System gemeldeten Ausfälle. Übernommen werden nur benannte Felder (keine Feldauswahl in
/// der API; die CHAP-Daten der Initiatoren übernimmt der Leser nie, nur ob CHAP eingestellt ist). Feldnamen und Werte nach dem
/// SANtricity-SDK und der Ansible-Collection; an einem echten System ist nichts geprüft.
/// </summary>
internal static partial class SantricityReader
{
    private static readonly string[] ListKeys =
    [
        "controllers", "hardware", "shelves", "disks", "pools", "volumes", "hosts", "hostGroups", "mappings", "interfaces", "replication",
    ];

    /// <summary>So viele Ausfälle nennt ITDoku höchstens einzeln.</summary>
    internal const int MaxFailures = 20;

    public static async Task ReadAsync(CollectContext ctx, SafeSantricityApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();
        var problems = new List<string>();

        ctx.Step("Erkennen (ohne Kennwort)");
        await api.IdentifyAsync(ct).ConfigureAwait(false);

        // Erste Anfrage mit Kennwort außerhalb eines Abschnitts: Eine Ablehnung beendet den Auftrag.
        ctx.Step("System lesen (Anmeldung)");
        var systems = await api.GetAsync(StorageApiPolicy.SantricitySystems, ct).ConfigureAwait(false);
        string? status = null;
        if (systems.Body is { } systemList)
        {
            // Eingebettet ist es genau ein System mit der ID 1; alles andere (der Proxy verwaltet viele) liest ITDoku nicht.
            var entries = systemList.ValueKind == JsonValueKind.Array ? systemList.EnumerateArray().ToList() : [];
            if (entries.Count != 1 || entries[0].ValueKind != JsonValueKind.Object || Text(entries[0], "id") != "1"
                || (Text(entries[0], "wwn") is null && Text(entries[0], "chassisSerialNumber") is null))
                throw new IOException("SANtricity: Systemliste ohne genau ein System mit der ID 1 (kein eingebettetes System?)");
            ctx.MarkLoginAccepted();
            status = SystemInfo(entries[0], system);
        }
        else
        {
            ctx.MarkLoginAccepted();
            Missing(ctx, "System", systems.Problem!);
        }

        var failuresRead = false;
        async Task Read(string what, string request, Action<JsonElement> map)
        {
            await ctx.SectionAsync($"{what} lesen", async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    Missing(ctx, what, problem);
                    return;
                }
                try
                {
                    map(reply.Body!.Value);
                }
                // Falsches Format (Objekt statt Liste o. ä.): nicht still als „leer“ werten, sonst wäre „OK“ ohne Beleg möglich.
                catch (UnexpectedFormatException ex)
                {
                    Missing(ctx, what, ex.Message);
                }
            }).ConfigureAwait(false);
        }

        await Read("Firmware", StorageApiPolicy.SantricityFirmware, f => SetText(system, "firmware",
            Module(f, "bundleDisplay") ?? Module(f, "bundle") ?? Str(system, "firmware"))).ConfigureAwait(false);

        // Erst Hardware (Gehäuse-Nummern), Pools, Host-Gruppen und Host-Typen: andere Listen verweisen darauf.
        var trays = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read("Hardware", StorageApiPolicy.SantricityHardware, h => Hardware(data, h, trays, problems)).ConfigureAwait(false);
        await Read("Controller", StorageApiPolicy.SantricityControllers, b => Each(b, c =>
        {
            var row = Row(("name", Text(c, "physicalLocation.label") is { } label ? "Controller " + label : Text(c, "id")),
                ("model", Text(c, "modelName")), ("serial", Text(c, "serialNumber")), ("version", Text(c, "appVersion")),
                ("active", Bool(c, "active") switch { true => "ja", false => "nein", _ => null }), ("status", State(c, "status")));
            Add(data, "controllers", row);
            if (Raw(c, "status") is { } s && s != "optimal") problems.Add($"{Str(row, "name") ?? "Controller ?"}: {Str(row, "status")}");
        })).ConfigureAwait(false);

        var pools = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read("Pools und Volume-Gruppen", StorageApiPolicy.SantricityPools, b => Each(b, p =>
        {
            var name = Text(p, "label") ?? Text(p, "name");
            if ((Text(p, "volumeGroupRef") ?? Text(p, "id")) is { } reference && name is not null) pools[reference] = name;
            var size = Bytes(p, "totalRaidedSpace");
            var used = Bytes(p, "usedSpace");
            Add(data, "pools", Row(("name", name), ("type", Bool(p, "diskPool") == true ? "Disk Pool (DDP)" : "Volume-Gruppe"),
                ("raid", Raid(Raw(p, "raidLevel"))), ("media", Medium(Raw(p, "driveMediaType"))), ("size", Size(size)), ("used", Size(used)),
                ("free", Size(Bytes(p, "freeSpace"))), ("usedPercent", Percent(used, size)), ("status", State(p, "raidStatus"))));
            if (Raw(p, "raidStatus") is { } s && BadVolume.Contains(s)) problems.Add($"Pool {name ?? "?"}: {Translate(s)}");
        })).ConfigureAwait(false);

        await Read("Laufwerke", StorageApiPolicy.SantricityDrives, b => Each(b, d =>
        {
            var location = Join(":", Text(d, "physicalLocation.trayRef") is { } t ? trays.GetValueOrDefault(t, "?") : null, Text(d, "physicalLocation.slot"));
            var row = Row(("location", location), ("type", Join(" ", Medium(Raw(d, "phyDriveType")), Medium(Raw(d, "driveMediaType")))),
                ("size", Size(Bytes(d, "usableCapacity") ?? Bytes(d, "rawCapacity"))), ("model", Join(" ", Text(d, "manufacturer"), Text(d, "productID"))),
                ("serial", Text(d, "serialNumber")), ("firmware", Text(d, "firmwareVersion")),
                ("pool", Text(d, "currentVolumeGroupRef") is { } g ? pools.GetValueOrDefault(g) : null),
                ("usage", Bool(d, "hotSpare") == true ? "Hot-Spare" : null), ("status", State(d, "status")));
            Add(data, "disks", row);
            if (Raw(d, "status") is { } s && BadDrive.Contains(s)) problems.Add($"Laufwerk {location ?? "?"}: {Translate(s)}");
            else if (Bool(d, "pfa") == true) problems.Add($"Laufwerk {location ?? "?"}: Ausfall vorhergesagt");
        })).ConfigureAwait(false);

        var volumes = new Dictionary<string, string>(StringComparer.Ordinal);
        void Volume(JsonElement v, bool thin)
        {
            var name = Text(v, "label") ?? Text(v, "name");
            if ((Text(v, "volumeRef") ?? Text(v, "id")) is { } reference && name is not null) volumes[reference] = name;
            var size = Bytes(v, "capacity") ?? Bytes(v, "totalSizeInBytes");
            var used = thin ? Bytes(v, "currentProvisionedCapacity") : null;
            Add(data, "volumes", Row(("name", name), ("pool", Text(v, "volumeGroupRef") is { } g ? pools.GetValueOrDefault(g) : null),
                ("size", Size(size)), ("used", Size(used)), ("usedPercent", Percent(used, size)), ("thin", thin ? "ja" : "nein"),
                ("raid", Raid(Raw(v, "raidLevel"))), ("wwn", Text(v, "wwn") ?? Text(v, "worldWideName")),
                ("mapped", Bool(v, "mapped") switch { true => "ja", false => "nein", _ => null }), ("status", State(v, "status"))));
            if (Raw(v, "status") is { } s && (thin ? BadThin : BadVolume).Contains(s)) problems.Add($"Volume {name ?? "?"}: {Translate(s)}");
        }
        await Read("Volumes", StorageApiPolicy.SantricityVolumes, b => Each(b, v => Volume(v, thin: false))).ConfigureAwait(false);
        await Read("Thin-Volumes", StorageApiPolicy.SantricityThinVolumes, b => Each(b, v => Volume(v, thin: true))).ConfigureAwait(false);

        var groups = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read("Host-Gruppen", StorageApiPolicy.SantricityHostGroups, b => Each(b, g =>
        {
            var name = Text(g, "label") ?? Text(g, "name");
            if ((Text(g, "clusterRef") ?? Text(g, "id")) is { } reference && name is not null) groups[reference] = name;
        })).ConfigureAwait(false);
        var hostTypes = new Dictionary<long, string>();
        await Read("Host-Typen", StorageApiPolicy.SantricityHostTypes, b => Each(b, t =>
        {
            if (Long(t, "index") is { } index && Text(t, "name") is { } name) hostTypes[index] = name;
        })).ConfigureAwait(false);
        var hosts = new Dictionary<string, string>(StringComparer.Ordinal);
        var members = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await Read("Hosts", StorageApiPolicy.SantricityHosts, b => Each(b, h =>
        {
            var name = Text(h, "label") ?? Text(h, "name");
            if ((Text(h, "hostRef") ?? Text(h, "id")) is { } reference && name is not null) hosts[reference] = name;
            var group = Text(h, "clusterRef") is { } c ? groups.GetValueOrDefault(c) : null;
            if (group is not null && name is not null) (members.TryGetValue(group, out var m) ? m : members[group] = []).Add(name);
            Add(data, "hosts", Row(("name", name), ("group", group),
                ("type", Long(h, "hostTypeIndex") is { } i ? hostTypes.GetValueOrDefault(i, "Typ " + i.ToString(Inv)) : null),
                ("ids", JoinDistinct(Items(h, "hostSidePorts").Select(p => Text(p, "address")))), ("chap", Chap(h))));
        })).ConfigureAwait(false);
        foreach (var (group, names) in groups.Values.Distinct().Select(g => (g, members.GetValueOrDefault(g) ?? [])))
            Add(data, "hostGroups", Row(("name", group), ("members", names.Count > 0 ? string.Join(", ", names) : null)));

        await Read("Zuordnungen", StorageApiPolicy.SantricityMappings, b => Each(b, m =>
        {
            var target = Text(m, "mapRef") is { } r ? hosts.GetValueOrDefault(r) ?? (groups.GetValueOrDefault(r) is { } g ? "Gruppe " + g : null) : null;
            Add(data, "mappings", Row(("volume", Text(m, "volumeRef") is { } v ? volumes.GetValueOrDefault(v, "?") : null),
                ("host", target ?? (Raw(m, "type") == "all" ? "alle Hosts (Standardgruppe)" : null)), ("lun", Text(m, "lun"))));
        })).ConfigureAwait(false);

        // DNS und NTP stehen an jedem Anschluss (meist gleich): über alle Anschlüsse sammeln und einmal zusammenfassen.
        var dns = new List<string?>();
        var ntp = new List<string?>();
        await Read("Verwaltungsanschlüsse", StorageApiPolicy.SantricityManagement, b => Each(b, i =>
        {
            Add(data, "interfaces", Row(("name", Join(" ", Text(i, "controllerSlot") is { } slot ? "Controller " + slot : null, Text(i, "interfaceName"))),
                ("ip", Join(", ", Bool(i, "ipv4Enabled") != false && Text(i, "ipv4Address") is { } v4 && v4 != "0.0.0.0" ? v4 : null,
                    Bool(i, "ipv6Enabled") == true ? Ipv6(Text(i, "ipv6LocalAddress.address") ?? Text(i, "ipv6LocalAddress")) : null)),
                ("mode", Raw(i, "ipv4AddressConfigMethod") switch { "configDhcp" => "DHCP", "configStatic" => "statisch", _ => null }),
                ("status", Raw(i, "linkStatus") switch { "up" => "verbunden", "down" => "getrennt", "failed" => "Fehler", "none" => "keine", var x => x })));
            dns.AddRange(Addresses(i, "dnsProperties.acquisitionProperties.dnsServers"));
            ntp.AddRange(Addresses(i, "ntpProperties.acquisitionProperties.ntpServers"));
        })).ConfigureAwait(false);
        SetText(system, "dnsServers", JoinDistinct(dns));
        SetText(system, "ntpServers", JoinDistinct(ntp));

        await Read("Asynchrone Spiegelung", StorageApiPolicy.SantricityAsyncMirrors, b => Each(b, g =>
        {
            Add(data, "replication", Row(("name", Text(g, "label")), ("mode", "asynchron"), ("role", Role(Raw(g, "localRole") ?? Raw(g, "groupRole"))),
                ("partner", Text(g, "remoteTargetName")), ("status", Raw(g, "groupState") is { } s ? Translate(s) : null)));
            if (Raw(g, "groupState") is { } state && BadMirror.Contains(state)) problems.Add($"Spiegelgruppe {Text(g, "label") ?? "?"}: {Translate(state)}");
        })).ConfigureAwait(false);
        await Read("Synchrone Spiegelung", StorageApiPolicy.SantricitySyncMirrors, b => Each(b, p =>
        {
            var name = Text(p, "base") is { } baseRef ? volumes.GetValueOrDefault(baseRef) : null;
            Add(data, "replication", Row(("name", name ?? "Spiegelpaar"), ("mode", "synchron"), ("status", State(p, "status"))));
            if (Raw(p, "status") is { } s && BadMirror.Contains(s)) problems.Add($"Spiegelpaar {name ?? "?"}: {Translate(s)}");
        })).ConfigureAwait(false);
        await Read("Snapshot-Gruppen", StorageApiPolicy.SantricitySnapshotGroups, b =>
        {
            if (b.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException("Antwort ist keine Liste");
            var count = b.GetArrayLength();
            if (count > 0) system["snapshots"] = $"{count.ToString(Inv)} Snapshot-Gruppe(n)";
        }).ConfigureAwait(false);

        // Ausfälle: was das System selbst als Problem meldet (Recovery Guru). Nur die Kennungen, keine Texte des Geräts.
        await Read("Ausfälle", StorageApiPolicy.SantricityFailures, b =>
        {
            // Nur eine Liste aus Objekten belegt „keine Ausfälle“; ein anderes Format darf nicht still zu „OK“ werden.
            if (b.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException("Antwort ist keine Liste");
            if (b.EnumerateArray().Any(f => f.ValueKind != JsonValueKind.Object)) throw new UnexpectedFormatException("unerwarteter Eintrag in der Liste");
            failuresRead = true;
            var failures = b.EnumerateArray().ToList();
            foreach (var f in failures.Take(MaxFailures))
                problems.Add($"Ausfall gemeldet: {Raw(f, "failureType") ?? "unbekannt"}{(Raw(f, "objectType") is { } o ? $" ({o})" : "")}");
            if (failures.Count > MaxFailures) problems.Add($"… und {(failures.Count - MaxFailures).ToString(Inv)} weitere Ausfälle");
        }).ConfigureAwait(false);

        if (status is not null && status != "optimal") problems.Insert(0, $"Systemzustand: {Translate(status)}");
        data["problems"] = new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
        // „OK“ nur mit Beleg: System „optimal“, Ausfälle gelesen und leer, kein Abschnitt fehlt.
        SetText(system, "health", problems.Count > 0 ? "Probleme gemeldet"
            : status == "optimal" && failuresRead && ctx.Output.Status != Core.Model.CollectStatus.Partial ? "OK" : null);

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = "Projektliste";
        data["api"] = "SANtricity Web Services" + (api.ServicesVersion is { } v2 ? " " + v2 : "") + " (eingebettet, Benutzer und Kennwort, nur GET)";
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Beide Controller haben eine eigene Adresse: ein Schlüssel je System (WWN, sonst Seriennummer).
        var key = "storageapi:santricity:" + (Str(system, "wwn") ?? Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
        var first = await ctx.OnceAsync(key, () =>
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Publish(StorageApiCollector.ReadByKey, key, replace: true);
            return Task.FromResult(true);
        }).ConfigureAwait(false);
        if (!first)
        {
            var reader = ctx.Published(StorageApiCollector.ReadByKey).GetValueOrDefault(key) ?? "eine andere Adresse";
            ctx.Output.Data.Clear();
            ctx.Output.Status = Core.Model.CollectStatus.Covered;
            ctx.Output.Warnings.Add($"Wird über {reader} dokumentiert (gleiches System)");
        }
    }

    private static void Missing(CollectContext ctx, string what, string problem)
    {
        ctx.Output.Warnings.Add($"{what}: {problem}");
        ctx.Output.Status = Core.Model.CollectStatus.Partial;
    }

    private sealed class UnexpectedFormatException(string message) : Exception(message);

    private static void Each(JsonElement body, Action<JsonElement> map)
    {
        if (body.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException("Antwort ist keine Liste");
        foreach (var item in body.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)) map(item);
    }

    // ---------- Abbildung ----------

    /// <summary>Systemfelder; gibt den rohen Zustand zurück („optimal“, „needsAttn“ …).</summary>
    private static string? SystemInfo(JsonElement s, JsonObject system)
    {
        SetText(system, "name", Text(s, "name"));
        SetText(system, "model", Text(s, "model"));
        SetText(system, "serial", Text(s, "chassisSerialNumber"));
        SetText(system, "wwn", Text(s, "wwn"));
        SetText(system, "firmware", Text(s, "fwVersion"));
        SetText(system, "managementIp", JoinDistinct([Text(s, "ip1"), Text(s, "ip2")]));
        var used = Bytes(s, "usedPoolSpace");
        var free = Bytes(s, "freePoolSpace");
        SetText(system, "capacity", Join(", ", used is { } u && free is { } f ? Size(u + f) + " in Pools" : null, Size(free) is { } fr ? fr + " frei" : null,
            Bytes(s, "unconfiguredSpace") is > 0 and var un ? Size(un) + " nicht zugewiesen" : null));
        SetText(system, "encryption", Bool(s, "securityKeyEnabled") switch { true => "Laufwerksschlüssel eingerichtet", false => "nein", _ => null });
        SetText(system, "autoSupport", Bool(s, "asupEnabled") switch { true => "an", false => "aus", _ => null });
        SetText(system, "hotSpares", Text(s, "hotSpareCount"));
        var status = Raw(s, "status");
        SetText(system, "state", status is null ? null : Translate(status));
        return status;
    }

    private static void Hardware(JsonObject data, JsonElement h, Dictionary<string, string> trays, List<string> problems)
    {
        if (h.ValueKind != JsonValueKind.Object) throw new UnexpectedFormatException("Antwort ist kein Objekt");
        foreach (var t in Items(h, "trays"))
        {
            var id = Text(t, "trayId");
            if (Text(t, "trayRef") is { } reference && id is not null) trays[reference] = id;
            Add(data, "shelves", Row(("name", id is null ? null : "Gehäuse " + id), ("type", Text(t, "type")), ("model", Text(t, "partNumber")),
                ("serial", Text(t, "serialNumber"))));
        }
        void Parts(string list, string kind, HashSet<string> bad)
        {
            foreach (var p in Items(h, list))
            {
                var where = Join(", ", Text(p, "physicalLocation.trayRef") is { } t ? "Gehäuse " + trays.GetValueOrDefault(t, "?") : null,
                    Text(p, "physicalLocation.slot") is { } slot ? "Platz " + slot : null);
                var name = Join(" ", kind, where is null ? null : $"({where})") ?? kind;
                Add(data, "hardware", Row(("name", name), ("type", kind), ("model", Text(p, "partNumber")), ("serial", Text(p, "serialNumber")),
                    ("status", State(p, "status"))));
                if (Raw(p, "status") is { } s && bad.Contains(s)) problems.Add($"{name}: {Translate(s)}");
            }
        }
        Parts("powerSupplies", "Netzteil", BadPart);
        Parts("fans", "Lüfter", BadPart);
        Parts("batteries", "Batterie", BadBattery);
        Parts("thermalSensors", "Temperaturfühler", BadThermal);
        Parts("esms", "IOM", BadPart);
    }

    /// <summary>Nur ob CHAP an einem Initiator eingestellt ist; die Geheimnisse (verschlüsselt) und Namen übernimmt ITDoku nie.</summary>
    private static string? Chap(JsonElement h)
    {
        var methods = Items(h, "initiators").SelectMany(i => Items(i, "configuredAuthMethods.authMethodData")).Select(m => Raw(m, "authMethod")).ToList();
        if (methods.Count == 0) return null;
        return methods.Contains("chap") ? "ja" : "nein";
    }

    private static string? Module(JsonElement f, string module) =>
        Items(f, "codeVersions").Where(c => Text(c, "codeModule") == module).Select(c => Text(c, "versionString")).FirstOrDefault(v => v is not null);

    /// <summary>Adressen aus Listen wie dnsServers/ntpServers: Texte oder Objekte mit ipv4Address/ipv6Address/domainName (auch unter ipvxAddress).</summary>
    private static IEnumerable<string?> Addresses(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a
            ? a.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? Clean(x.GetString())
                : x.ValueKind == JsonValueKind.Object ? Text(x, "domainName") ?? Text(x, "ipv4Address") ?? Text(x, "ipv6Address")
                  ?? Text(x, "ipvxAddress.ipv4Address") ?? Text(x, "ipvxAddress.ipv6Address") : null)
            : [];

    /// <summary>Größe in Bytes: SANtricity liefert sie teils als Zahl, teils als Text aus Ziffern („capacity“: "1099511627776").</summary>
    internal static long? Bytes(JsonElement e, string path) => At(e, path) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt64(out var v) => v,
        { ValueKind: JsonValueKind.String } s when s.GetString() is { Length: > 0 and <= 19 } t && t.All(char.IsAsciiDigit)
            && long.TryParse(t, System.Globalization.NumberStyles.None, Inv, out var v) => v,
        _ => null,
    };

    /// <summary>Aufzählungswert des Geräts als Kennung (nur Buchstaben, Ziffern, „_“); anderes gilt als fehlend.</summary>
    private static string? Raw(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.String } v && v.GetString() is { } s && Identifier().IsMatch(s) ? s : null;

    [GeneratedRegex(@"^[A-Za-z0-9_]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    private static string? State(JsonElement e, string path) => Raw(e, path) is { } s ? Translate(s) : null;

    /// <summary>Zustand auf Deutsch; Unbekanntes bleibt als Kennung des Geräts lesbar.</summary>
    internal static string Translate(string value) => Names.GetValueOrDefault(value, value);

    private static string? Raid(string? level) => level switch
    {
        null => null,
        "raidDiskPool" => "DDP",
        // raid1 heißt bei SANtricity RAID 1 oder, ab mehr als zwei Laufwerken, RAID 10.
        "raid1" => "RAID 1/10",
        "raid0" or "raid3" or "raid5" or "raid6" => "RAID " + level[4..],
        "raid10" => "RAID 10",
        _ => level,
    };

    private static string? Medium(string? value) => value switch
    {
        null => null,
        "mixed" => "gemischt",
        "unknown" => "unbekannt",
        "fibre" => "FC",
        _ => value.ToUpperInvariant(),
    };

    /// <summary>IPv6 liefert SANtricity als 32 Hexziffern ohne Doppelpunkte; dann in Vierergruppen trennen.</summary>
    private static string? Ipv6(string? value) =>
        value is { Length: 32 } v && v.All(char.IsAsciiHexDigit) ? string.Join(":", Enumerable.Range(0, 8).Select(k => v.Substring(k * 4, 4))).ToLowerInvariant() : value;

    private static string? Role(string? role) => role switch
    {
        "primary" => "primär",
        "secondary" => "sekundär",
        _ => role,
    };

    private static readonly Dictionary<string, string> Names = new(StringComparer.Ordinal)
    {
        ["optimal"] = "optimal", ["needsAttn"] = "Wartung nötig", ["needsAttention"] = "Wartung nötig", ["offline"] = "offline",
        ["failed"] = "ausgefallen", ["degraded"] = "beeinträchtigt", ["impaired"] = "eingeschränkt", ["removed"] = "entfernt",
        ["lockDown"] = "gesperrt (Lockdown)", ["serviceMode"] = "Wartungsmodus", ["suspended"] = "angehalten", ["unknown"] = "unbekannt",
        ["creating"] = "wird angelegt", ["deleting"] = "wird gelöscht", ["replaced"] = "ersetzt", ["bypassed"] = "umgangen",
        ["unresponsive"] = "antwortet nicht", ["incompatible"] = "nicht kompatibel", ["dataRelocation"] = "Daten werden verschoben",
        ["preFailCopy"] = "Kopie vor Ausfall", ["preFailCopyPending"] = "Kopie vor Ausfall ausstehend", ["noinput"] = "keine Eingangsspannung",
        ["fullCharging"] = "wird voll geladen", ["nearExpiration"] = "läuft bald ab", ["expired"] = "abgelaufen", ["learning"] = "Lernzyklus",
        ["overtemp"] = "überhitzt", ["notInConfig"] = "nicht konfiguriert", ["configMismatch"] = "falsche Konfiguration",
        ["maintenanceCharging"] = "Erhaltungsladung", ["replacementRequired"] = "Austausch nötig", ["nominalTempExceed"] = "Temperatur erhöht",
        ["maxTempExceed"] = "Temperatur kritisch", ["unsupported"] = "nicht unterstützt", ["uncertified"] = "nicht zertifiziert",
        ["full"] = "voll", ["overThresh"] = "über Schwelle", ["initializing"] = "wird initialisiert", ["rpaParErr"] = "Cache-Paritätsfehler",
        ["unsynchronized"] = "nicht synchron", ["synchronizing"] = "wird synchronisiert", ["notready"] = "nicht bereit",
        ["failedsuspended"] = "ausgefallen, angehalten", ["degradedSynchronizing"] = "beeinträchtigt, wird synchronisiert",
        ["degradedUnsynchronized"] = "beeinträchtigt, nicht synchron", ["paused"] = "pausiert", ["orphan"] = "verwaist",
    };

    // ---------- Vom System gemeldete Zustände, die ein Problem sind (keine eigenen Schwellen) ----------

    private static readonly HashSet<string> BadVolume = ["failed", "degraded", "impaired"];
    private static readonly HashSet<string> BadThin = ["failed", "full"];
    private static readonly HashSet<string> BadDrive =
        ["failed", "bypassed", "unresponsive", "removed", "incompatible", "preFailCopy", "preFailCopyPending"];
    private static readonly HashSet<string> BadPart = ["failed", "removed", "noinput", "unsupported", "uncertified"];
    private static readonly HashSet<string> BadBattery =
        ["failed", "removed", "nearExpiration", "expired", "overtemp", "configMismatch", "replacementRequired", "notInConfig"];
    private static readonly HashSet<string> BadThermal = ["nominalTempExceed", "maxTempExceed", "removed"];
    private static readonly HashSet<string> BadMirror =
        ["failed", "suspended", "failedsuspended", "unsynchronized", "degradedUnsynchronized", "orphan", "paused"];
}
