using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// NetApp E-Series/EF-Series and Lenovo ThinkSystem DE via the embedded SANtricity Web Services into the storage system model:
/// system, controllers, hardware (enclosures, power supplies, fans, batteries, temperature), drives, pools and volume groups,
/// volumes (thin too), hosts with host groups and ports, mappings, management ports with DNS and NTP, mirroring, snapshot
/// groups and the failures reported by the system. Only named fields are taken over (no field selection in the API; the reader
/// never takes over the CHAP data of the initiators, only whether CHAP is configured). Field names and values according to the
/// SANtricity SDK and the Ansible collection; nothing has been verified on a real system.
/// </summary>
internal static partial class SantricityReader
{
    private static readonly string[] ListKeys =
    [
        "controllers", "hardware", "shelves", "disks", "pools", "volumes", "hosts", "hostGroups", "mappings", "interfaces", "replication",
    ];

    /// <summary>ITDoku names at most this many failures individually.</summary>
    internal const int MaxFailures = 20;

    public static async Task ReadAsync(CollectContext ctx, SafeSantricityApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();
        var problems = new List<string>();

        ctx.Step(Tr("Detect (without password)"));
        await api.IdentifyAsync(ct).ConfigureAwait(false);

        // First request with a password outside a section: a rejection ends the job.
        ctx.Step(Tr("Read system (logon)"));
        var systems = await api.GetAsync(StorageApiPolicy.SantricitySystems, ct).ConfigureAwait(false);
        string? status = null;
        if (systems.Body is { } systemList)
        {
            // Embedded, it is exactly one system with ID 1; ITDoku does not read anything else (the proxy manages many).
            var entries = systemList.ValueKind == JsonValueKind.Array ? systemList.EnumerateArray().ToList() : [];
            if (entries.Count != 1 || entries[0].ValueKind != JsonValueKind.Object || Text(entries[0], "id") != "1"
                || (Text(entries[0], "wwn") is null && Text(entries[0], "chassisSerialNumber") is null))
                throw new IOException(Tr("SANtricity: system list does not contain exactly one system with ID 1 (not an embedded "
                                         + "system?)"));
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
            await ctx.SectionAsync(Tr($"Read {what}"), async () =>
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
                // Wrong format (object instead of list or similar): do not silently treat it as "empty", otherwise "OK" would
                // be possible without evidence.
                catch (UnexpectedFormatException ex)
                {
                    Missing(ctx, what, ex.Message);
                }
            }).ConfigureAwait(false);
        }

        await Read("Firmware", StorageApiPolicy.SantricityFirmware, f => SetText(system, "firmware",
            Module(f, "bundleDisplay") ?? Module(f, "bundle") ?? Str(system, "firmware"))).ConfigureAwait(false);

        // First hardware (enclosure numbers), pools, host groups and host types: other lists refer to them.
        var trays = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read("Hardware", StorageApiPolicy.SantricityHardware, h => Hardware(data, h, trays, problems)).ConfigureAwait(false);
        await Read("Controller", StorageApiPolicy.SantricityControllers, b => Each(b, c =>
        {
            var row = Row(("name", Text(c, "physicalLocation.label") is { } label ? "Controller " + label : Text(c, "id")),
                ("model", Text(c, "modelName")), ("serial", Text(c, "serialNumber")), ("version", Text(c, "appVersion")),
                ("active", Bool(c, "active") switch { true => Tr("yes"), false => Tr("no"), _ => null }), ("status", State(c, "status")));
            Add(data, "controllers", row);
            if (Raw(c, "status") is { } s && s != "optimal") problems.Add($"{Str(row, "name") ?? "Controller ?"}: {Str(row, "status")}");
        })).ConfigureAwait(false);

        var pools = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read(Tr("Pools and volume groups"), StorageApiPolicy.SantricityPools, b => Each(b, p =>
        {
            var name = Text(p, "label") ?? Text(p, "name");
            if ((Text(p, "volumeGroupRef") ?? Text(p, "id")) is { } reference && name is not null) pools[reference] = name;
            var size = Bytes(p, "totalRaidedSpace");
            var used = Bytes(p, "usedSpace");
            Add(data, "pools", Row(("name", name), ("type", Bool(p, "diskPool") == true ? "Disk Pool (DDP)" : Tr("Volume group")),
                ("raid", Raid(Raw(p, "raidLevel"))), ("media", Medium(Raw(p, "driveMediaType"))), ("size", Size(size)), ("used", Size(used)),
                ("free", Size(Bytes(p, "freeSpace"))), ("usedPercent", Percent(used, size)), ("status", State(p, "raidStatus"))));
            if (Raw(p, "raidStatus") is { } s && BadVolume.Contains(s)) problems.Add($"Pool {name ?? "?"}: {Translate(s)}");
        })).ConfigureAwait(false);

        await Read(Tr("Drives"), StorageApiPolicy.SantricityDrives, b => Each(b, d =>
        {
            var location = Join(":", Text(d, "physicalLocation.trayRef") is { } t ? trays.GetValueOrDefault(t, "?") : null, Text(d, "physicalLocation.slot"));
            var row = Row(("location", location), ("type", Join(" ", Medium(Raw(d, "phyDriveType")), Medium(Raw(d, "driveMediaType")))),
                ("size", Size(Bytes(d, "usableCapacity") ?? Bytes(d, "rawCapacity"))), ("model", Join(" ", Text(d, "manufacturer"), Text(d, "productID"))),
                ("serial", Text(d, "serialNumber")), ("firmware", Text(d, "firmwareVersion")),
                ("pool", Text(d, "currentVolumeGroupRef") is { } g ? pools.GetValueOrDefault(g) : null),
                ("usage", Bool(d, "hotSpare") == true ? Tr("Hot spare") : null), ("status", State(d, "status")));
            Add(data, "disks", row);
            if (Raw(d, "status") is { } s && BadDrive.Contains(s)) problems.Add(Tr($"Drive {location ?? "?"}: {Translate(s)}"));
            else if (Bool(d, "pfa") == true) problems.Add(Tr($"Drive {location ?? "?"}: failure predicted"));
        })).ConfigureAwait(false);

        var volumes = new Dictionary<string, string>(StringComparer.Ordinal);
        void Volume(JsonElement v, bool thin)
        {
            var name = Text(v, "label") ?? Text(v, "name");
            if ((Text(v, "volumeRef") ?? Text(v, "id")) is { } reference && name is not null) volumes[reference] = name;
            var size = Bytes(v, "capacity") ?? Bytes(v, "totalSizeInBytes");
            var used = thin ? Bytes(v, "currentProvisionedCapacity") : null;
            Add(data, "volumes", Row(("name", name), ("pool", Text(v, "volumeGroupRef") is { } g ? pools.GetValueOrDefault(g) : null),
                ("size", Size(size)), ("used", Size(used)), ("usedPercent", Percent(used, size)), ("thin", thin ? Tr("yes") : Tr("no")),
                ("raid", Raid(Raw(v, "raidLevel"))), ("wwn", Text(v, "wwn") ?? Text(v, "worldWideName")),
                ("mapped", Bool(v, "mapped") switch { true => Tr("yes"), false => Tr("no"), _ => null }), ("status", State(v, "status"))));
            if (Raw(v, "status") is { } s && (thin ? BadThin : BadVolume).Contains(s)) problems.Add($"Volume {name ?? "?"}: {Translate(s)}");
        }
        await Read("Volumes", StorageApiPolicy.SantricityVolumes, b => Each(b, v => Volume(v, thin: false))).ConfigureAwait(false);
        await Read(Tr("Thin volumes"), StorageApiPolicy.SantricityThinVolumes, b => Each(b, v => Volume(v, thin: true))).ConfigureAwait(false);

        var groups = new Dictionary<string, string>(StringComparer.Ordinal);
        await Read(Tr("Host groups"), StorageApiPolicy.SantricityHostGroups, b => Each(b, g =>
        {
            var name = Text(g, "label") ?? Text(g, "name");
            if ((Text(g, "clusterRef") ?? Text(g, "id")) is { } reference && name is not null) groups[reference] = name;
        })).ConfigureAwait(false);
        var hostTypes = new Dictionary<long, string>();
        await Read(Tr("Host types"), StorageApiPolicy.SantricityHostTypes, b => Each(b, t =>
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
                ("type", Long(h, "hostTypeIndex") is { } i ? hostTypes.GetValueOrDefault(i, Tr($"Type {i.ToString(Inv)}")) : null),
                ("ids", JoinDistinct(Items(h, "hostSidePorts").Select(p => Text(p, "address")))), ("chap", Chap(h))));
        })).ConfigureAwait(false);
        foreach (var (group, names) in groups.Values.Distinct().Select(g => (g, members.GetValueOrDefault(g) ?? [])))
            Add(data, "hostGroups", Row(("name", group), ("members", names.Count > 0 ? string.Join(", ", names) : null)));

        await Read(Tr("Mappings"), StorageApiPolicy.SantricityMappings, b => Each(b, m =>
        {
            var target = Text(m, "mapRef") is { } r ? hosts.GetValueOrDefault(r) ?? (groups.GetValueOrDefault(r) is { } g ? Tr($"Group {g}") : null) : null;
            Add(data, "mappings", Row(("volume", Text(m, "volumeRef") is { } v ? volumes.GetValueOrDefault(v, "?") : null),
                ("host", target ?? (Raw(m, "type") == "all" ? Tr("all hosts (default group)") : null)), ("lun", Text(m, "lun"))));
        })).ConfigureAwait(false);

        // DNS and NTP are on every port (usually identical): collect across all ports and summarize once.
        var dns = new List<string?>();
        var ntp = new List<string?>();
        await Read(Tr("Management ports"), StorageApiPolicy.SantricityManagement, b => Each(b, i =>
        {
            Add(data, "interfaces", Row(("name", Join(" ", Text(i, "controllerSlot") is { } slot ? "Controller " + slot : null, Text(i, "interfaceName"))),
                ("ip", Join(", ", Bool(i, "ipv4Enabled") != false && Text(i, "ipv4Address") is { } v4 && v4 != "0.0.0.0" ? v4 : null,
                    Bool(i, "ipv6Enabled") == true ? Ipv6(Text(i, "ipv6LocalAddress.address") ?? Text(i, "ipv6LocalAddress")) : null)),
                ("mode", Raw(i, "ipv4AddressConfigMethod") switch { "configDhcp" => "DHCP", "configStatic" => Tr("static"), _ => null }),
                ("status", Raw(i, "linkStatus") switch { "up" => Tr("connected"), "down" => Tr("disconnected"), "failed" => Tr("Error"), "none" => Tr("none"), var x => x })));
            dns.AddRange(Addresses(i, "dnsProperties.acquisitionProperties.dnsServers"));
            ntp.AddRange(Addresses(i, "ntpProperties.acquisitionProperties.ntpServers"));
        })).ConfigureAwait(false);
        SetText(system, "dnsServers", JoinDistinct(dns));
        SetText(system, "ntpServers", JoinDistinct(ntp));

        await Read(Tr("Asynchronous mirroring"), StorageApiPolicy.SantricityAsyncMirrors, b => Each(b, g =>
        {
            Add(data, "replication", Row(("name", Text(g, "label")), ("mode", Tr("asynchronous")), ("role", Role(Raw(g, "localRole") ?? Raw(g, "groupRole"))),
                ("partner", Text(g, "remoteTargetName")), ("status", Raw(g, "groupState") is { } s ? Translate(s) : null)));
            if (Raw(g, "groupState") is { } state && BadMirror.Contains(state)) problems.Add(Tr($"Mirror group {Text(g, "label") ?? "?"}: {Translate(state)}"));
        })).ConfigureAwait(false);
        await Read(Tr("Synchronous mirroring"), StorageApiPolicy.SantricitySyncMirrors, b => Each(b, p =>
        {
            var name = Text(p, "base") is { } baseRef ? volumes.GetValueOrDefault(baseRef) : null;
            Add(data, "replication", Row(("name", name ?? Tr("mirrored pair")), ("mode", Tr("synchronous")), ("status", State(p, "status"))));
            if (Raw(p, "status") is { } s && BadMirror.Contains(s)) problems.Add(Tr($"Mirrored pair {name ?? "?"}: {Translate(s)}"));
        })).ConfigureAwait(false);
        await Read(Tr("Snapshot groups"), StorageApiPolicy.SantricitySnapshotGroups, b =>
        {
            if (b.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException(Tr("response is not a list"));
            var count = b.GetArrayLength();
            if (count > 0) system["snapshots"] = Tr($"{count.ToString(Inv)} snapshot group(s)");
        }).ConfigureAwait(false);

        // Failures: what the system itself reports as a problem (Recovery Guru). Only the identifiers, no texts from the
        // device.
        await Read(Tr("Failures"), StorageApiPolicy.SantricityFailures, b =>
        {
            // Only a list of objects proves "no failures"; a different format must not silently become "OK".
            if (b.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException(Tr("response is not a list"));
            if (b.EnumerateArray().Any(f => f.ValueKind != JsonValueKind.Object)) throw new UnexpectedFormatException(Tr("unexpected entry in the list"));
            failuresRead = true;
            var failures = b.EnumerateArray().ToList();
            foreach (var f in failures.Take(MaxFailures))
                problems.Add(Tr($"Failure reported: {Raw(f, "failureType") ?? Tr("unknown")}{(Raw(f, "objectType") is { } o ? $" ({o})" : "")}"));
            if (failures.Count > MaxFailures) problems.Add(Tr($"… and {(failures.Count - MaxFailures).ToString(Inv)} more failures"));
        }).ConfigureAwait(false);

        if (status is not null && status != "optimal") problems.Insert(0, Tr($"System status: {Translate(status)}"));
        data["problems"] = new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
        // "OK" only with evidence: system "optimal", failures read and empty, no section missing.
        SetText(system, "health", problems.Count > 0 ? Tr("Problems reported")
            : status == "optimal" && failuresRead && ctx.Output.Status != Core.Model.CollectStatus.Partial ? "OK" : null);

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = Tr("Project list");
        data["api"] = Tr($"SANtricity Web Services{(api.ServicesVersion is { } v2 ? " " + v2 : "")} (embedded, user and password, GET "
                         + $"only)");
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Both controllers have their own address: one key per system (WWN, otherwise serial number).
        var key = "storageapi:santricity:" + (Str(system, "wwn") ?? Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
        var first = await ctx.OnceAsync(key, () =>
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Publish(StorageApiCollector.ReadByKey, key, replace: true);
            return Task.FromResult(true);
        }).ConfigureAwait(false);
        if (!first)
        {
            var reader = ctx.Published(StorageApiCollector.ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
            ctx.Output.Data.Clear();
            ctx.Output.Status = Core.Model.CollectStatus.Covered;
            ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same system)"));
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
        if (body.ValueKind != JsonValueKind.Array) throw new UnexpectedFormatException(Tr("response is not a list"));
        foreach (var item in body.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)) map(item);
    }

    // ---------- Mapping ----------

    /// <summary>System fields; returns the raw status ("optimal", "needsAttn" …).</summary>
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
        SetText(system, "capacity", Join(", ", used is { } u && free is { } f ? Tr($"{Size(u + f)} in pools") : null, Size(free) is { } fr ? Tr($"{fr} free") : null,
            Bytes(s, "unconfiguredSpace") is > 0 and var un ? Tr($"{Size(un)} unassigned") : null));
        SetText(system, "encryption", Bool(s, "securityKeyEnabled") switch { true => Tr("drive security key configured"), false => Tr("no"), _ => null });
        SetText(system, "autoSupport", Bool(s, "asupEnabled") switch { true => Tr("on"), false => Tr("off"), _ => null });
        SetText(system, "hotSpares", Text(s, "hotSpareCount"));
        var status = Raw(s, "status");
        SetText(system, "state", status is null ? null : Translate(status));
        return status;
    }

    private static void Hardware(JsonObject data, JsonElement h, Dictionary<string, string> trays, List<string> problems)
    {
        if (h.ValueKind != JsonValueKind.Object) throw new UnexpectedFormatException(Tr("response is not an object"));
        foreach (var t in Items(h, "trays"))
        {
            var id = Text(t, "trayId");
            if (Text(t, "trayRef") is { } reference && id is not null) trays[reference] = id;
            Add(data, "shelves", Row(("name", id is null ? null : Tr($"Enclosure {id}")), ("type", Text(t, "type")), ("model", Text(t, "partNumber")),
                ("serial", Text(t, "serialNumber"))));
        }
        void Parts(string list, string kind, HashSet<string> bad)
        {
            foreach (var p in Items(h, list))
            {
                var where = Join(", ", Text(p, "physicalLocation.trayRef") is { } t ? Tr($"Enclosure {trays.GetValueOrDefault(t, "?")}") : null,
                    Text(p, "physicalLocation.slot") is { } slot ? Tr($"Slot {slot}") : null);
                var name = Join(" ", kind, where is null ? null : $"({where})") ?? kind;
                Add(data, "hardware", Row(("name", name), ("type", kind), ("model", Text(p, "partNumber")), ("serial", Text(p, "serialNumber")),
                    ("status", State(p, "status"))));
                if (Raw(p, "status") is { } s && bad.Contains(s)) problems.Add($"{name}: {Translate(s)}");
            }
        }
        Parts("powerSupplies", Tr("Power supply"), BadPart);
        Parts("fans", Tr("Fan"), BadPart);
        Parts("batteries", Tr("Battery"), BadBattery);
        Parts("thermalSensors", Tr("Temperature sensor"), BadThermal);
        Parts("esms", "IOM", BadPart);
    }

    /// <summary>Only whether CHAP is configured on an initiator; ITDoku never takes over the secrets (encrypted) or
    /// names.</summary>
    private static string? Chap(JsonElement h)
    {
        var methods = Items(h, "initiators").SelectMany(i => Items(i, "configuredAuthMethods.authMethodData")).Select(m => Raw(m, "authMethod")).ToList();
        if (methods.Count == 0) return null;
        return methods.Contains("chap") ? Tr("yes") : Tr("no");
    }

    private static string? Module(JsonElement f, string module) =>
        Items(f, "codeVersions").Where(c => Text(c, "codeModule") == module).Select(c => Text(c, "versionString")).FirstOrDefault(v => v is not null);

    /// <summary>Addresses from lists such as dnsServers/ntpServers: texts or objects with ipv4Address/ipv6Address/domainName
    /// (also under ipvxAddress).</summary>
    private static IEnumerable<string?> Addresses(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Array } a
            ? a.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? Clean(x.GetString())
                : x.ValueKind == JsonValueKind.Object ? Text(x, "domainName") ?? Text(x, "ipv4Address") ?? Text(x, "ipv6Address")
                  ?? Text(x, "ipvxAddress.ipv4Address") ?? Text(x, "ipvxAddress.ipv6Address") : null)
            : [];

    /// <summary>Size in bytes: SANtricity delivers it partly as a number, partly as a text of digits ("capacity":
    /// "1099511627776").</summary>
    internal static long? Bytes(JsonElement e, string path) => At(e, path) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt64(out var v) => v,
        { ValueKind: JsonValueKind.String } s when s.GetString() is { Length: > 0 and <= 19 } t && t.All(char.IsAsciiDigit)
            && long.TryParse(t, System.Globalization.NumberStyles.None, Inv, out var v) => v,
        _ => null,
    };

    /// <summary>Enumeration value of the device as an identifier (only letters, digits, "_"); anything else counts as
    /// missing.</summary>
    private static string? Raw(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.String } v && v.GetString() is { } s && Identifier().IsMatch(s) ? s : null;

    [GeneratedRegex(@"^[A-Za-z0-9_]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    private static string? State(JsonElement e, string path) => Raw(e, path) is { } s ? Translate(s) : null;

    /// <summary>Status in German; unknown values remain readable as the device's identifier.</summary>
    internal static string Translate(string value) => Names.GetValueOrDefault(value, value);

    private static string? Raid(string? level) => level switch
    {
        null => null,
        "raidDiskPool" => "DDP",
        // With SANtricity, raid1 means RAID 1 or, with more than two drives, RAID 10.
        "raid1" => "RAID 1/10",
        "raid0" or "raid3" or "raid5" or "raid6" => "RAID " + level[4..],
        "raid10" => "RAID 10",
        _ => level,
    };

    private static string? Medium(string? value) => value switch
    {
        null => null,
        "mixed" => Tr("mixed"),
        "unknown" => Tr("unknown"),
        "fibre" => "FC",
        _ => value.ToUpperInvariant(),
    };

    /// <summary>SANtricity delivers IPv6 as 32 hex digits without colons; then split into groups of four.</summary>
    private static string? Ipv6(string? value) =>
        value is { Length: 32 } v && v.All(char.IsAsciiHexDigit) ? string.Join(":", Enumerable.Range(0, 8).Select(k => v.Substring(k * 4, 4))).ToLowerInvariant() : value;

    private static string? Role(string? role) => role switch
    {
        "primary" => Tr("primary"),
        "secondary" => Tr("secondary"),
        _ => role,
    };

    private static Dictionary<string, string> Names => NamesByLanguage.Value;

    private static readonly PerLanguage<Dictionary<string, string>> NamesByLanguage = new(() => new(StringComparer.Ordinal)
    {
        ["optimal"] = "optimal", ["needsAttn"] = Tr("maintenance required"), ["needsAttention"] = Tr("maintenance required"), ["offline"] = "offline",
        ["failed"] = Tr("down"), ["degraded"] = Tr("degraded"), ["impaired"] = Tr("restricted"), ["removed"] = Tr("removed"),
        ["lockDown"] = Tr("locked (lockdown)"), ["serviceMode"] = Tr("maintenance mode"), ["suspended"] = Tr("paused"), ["unknown"] = Tr("unknown"),
        ["creating"] = Tr("being created"), ["deleting"] = Tr("being deleted"), ["replaced"] = Tr("replaced"), ["bypassed"] = Tr("bypassed"),
        ["unresponsive"] = Tr("not responding"), ["incompatible"] = Tr("incompatible"), ["dataRelocation"] = Tr("data being moved"),
        ["preFailCopy"] = Tr("preemptive copy"), ["preFailCopyPending"] = Tr("preemptive copy pending"), ["noinput"] = Tr("no input voltage"),
        ["fullCharging"] = Tr("charging to full"), ["nearExpiration"] = Tr("expiring soon"), ["expired"] = Tr("expired"), ["learning"] = Tr("Learning cycle"),
        ["overtemp"] = Tr("overheated"), ["notInConfig"] = Tr("not configured"), ["configMismatch"] = Tr("wrong configuration"),
        ["maintenanceCharging"] = Tr("Float charge"), ["replacementRequired"] = Tr("replacement required"), ["nominalTempExceed"] = Tr("temperature elevated"),
        ["maxTempExceed"] = Tr("temperature critical"), ["unsupported"] = Tr("not supported"), ["uncertified"] = Tr("not certified"),
        ["full"] = Tr("full"), ["overThresh"] = Tr("above threshold"), ["initializing"] = Tr("initializing"), ["rpaParErr"] = Tr("cache parity error"),
        ["unsynchronized"] = Tr("not synchronized"), ["synchronizing"] = Tr("synchronizing"), ["notready"] = Tr("not ready"),
        ["failedsuspended"] = Tr("failed, paused"), ["degradedSynchronizing"] = Tr("degraded, synchronizing"),
        ["degradedUnsynchronized"] = Tr("degraded, not synchronized"), ["paused"] = Tr("paused"), ["orphan"] = Tr("orphaned"),
    });

    // ---------- States reported by the system that are a problem (no thresholds of our own) ----------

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
