using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Dell Unity / Unity XT via the REST API into the storage system model: storage processors, enclosures (DPE, DAE), hardware
/// (power supplies, fans, batteries, I/O modules), drives, pools, LUNs, hosts with initiators and mappings, NAS servers with
/// file systems, SMB shares and NFS exports, network, replication, accounts, licenses and active alerts. Only named fields are
/// taken over, from "health" only the value (never the device's texts). Field names according to Dell's REST API Reference
/// Guide 5.4; nothing has been verified on a real system.
/// </summary>
internal static class UnityReader
{
    private static readonly string[] ListKeys =
    [
        "controllers", "shelves", "hardware", "disks", "pools", "volumes", "hosts", "mappings", "svms", "filesystems", "shares", "exports",
        "interfaces", "ports", "replication", "accounts", "licenses", "events",
    ];

    /// <summary>At most this many active alerts go into the document (the newest; ITDoku also requests only that
    /// many).</summary>
    internal const int MaxEvents = 50;

    public static async Task ReadAsync(CollectContext ctx, SafeUnityApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Detection and logon outside a section: a foreign service or a rejection ends the job.
        ctx.Step(Tr("Detect"));
        await api.IdentifyAsync(ct).ConfigureAwait(false);
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();

        // complete: false for lists that deliberately show only an excerpt (alerts); there "more available" is not worth a
        // hint.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true)
        {
            await ctx.SectionAsync(Tr($"Read {what}"), async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    ctx.Output.Warnings.Add($"{what}: {problem}");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add(Tr($"{what}: more than {StorageApiPolicy.UnityMaxRecords} entries; only those returned "
                                               + $"were used"));
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                foreach (var record in reply.Body!.Value.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)) map(record);
            }).ConfigureAwait(false);
        }

        await Read("System", StorageApiPolicy.UnitySystem, s =>
        {
            SetText(system, "name", Text(s, "name"));
            SetText(system, "model", Text(s, "model"));
            SetText(system, "serial", Text(s, "serialNumber"));
            SetText(system, "platform", Text(s, "platform"));
            SetText(system, "allFlash", YesNo(s, "isAllFlash"));
            SetText(system, "systemHealth", Health(s));
        }).ConfigureAwait(false);
        // Multiple entries are not expected; then the first one applies.
        await Read("Software", StorageApiPolicy.UnitySoftware, v =>
        {
            if (Str(system, "firmware") is null)
                SetText(system, "firmware", (Text(v, "fullVersion") ?? Text(v, "version")) is { } ver ? "Unity OE " + ver : null);
        }).ConfigureAwait(false);
        // Fallback to detection (read without logon, therefore cleaned and truncated like any device text).
        if (Str(system, "firmware") is null && Clean(api.Identity.Version) is { } identified) SetText(system, "firmware", "Unity OE " + identified);
        if (Str(system, "model") is null) SetText(system, "model", Clean(api.Identity.Model));
        if (Str(system, "name") is null) SetText(system, "name", Clean(api.Identity.Name));

        await Read(Tr("Storage processors"), StorageApiPolicy.UnityStorageProcessors, p => Add(data, "controllers", Row(
            ("name", Text(p, "name")), ("model", Text(p, "model")), ("serial", Text(p, "emcSerialNumber")),
            ("memory", Long(p, "memorySize") is { } mb ? Size(mb * 1024 * 1024) : null), ("status", Status(p))))).ConfigureAwait(false);
        string? dpeSerial = null;
        await Read("DPE", StorageApiPolicy.UnityDpes, e =>
        {
            dpeSerial ??= Text(e, "emcSerialNumber");
            Add(data, "shelves", Enclosure(e, Tr("DPE (with storage processors)")));
        }).ConfigureAwait(false);
        await Read("DAE", StorageApiPolicy.UnityDaes, e => Add(data, "shelves", Enclosure(e, Tr("DAE (expansion)")))).ConfigureAwait(false);
        await Read(Tr("Power supplies"), StorageApiPolicy.UnityPowerSupplies, h => Add(data, "hardware", Part(h, Tr("Power supply")))).ConfigureAwait(false);
        await Read(Tr("Fan"), StorageApiPolicy.UnityFans, h => Add(data, "hardware", Part(h, Tr("Fan")))).ConfigureAwait(false);
        await Read(Tr("Batteries"), StorageApiPolicy.UnityBatteries, h => Add(data, "hardware", Part(h, Tr("Battery")))).ConfigureAwait(false);
        await Read(Tr("I/O modules"), StorageApiPolicy.UnityIoModules, h => Add(data, "hardware", Part(h, Tr("I/O module")))).ConfigureAwait(false);
        await Read(Tr("Drives"), StorageApiPolicy.UnityDisks, d => Add(data, "disks", Row(
            ("location", Text(d, "name")), ("type", Tier(Long(d, "tierType"))), ("size", Size(Long(d, "size"))),
            ("rpm", Long(d, "rpm") is > 0 and long rpm ? rpm.ToString(Inv) : null), ("firmware", Text(d, "version")), ("pool", Text(d, "pool.name")),
            ("model", Text(d, "model")), ("serial", Text(d, "emcSerialNumber")), ("status", Status(d))))).ConfigureAwait(false);

        await Read("Pools", StorageApiPolicy.UnityPools, p =>
        {
            var size = Long(p, "sizeTotal");
            var used = Long(p, "sizeUsed");
            Add(data, "pools", Row(("name", Text(p, "name")), ("raid", Raid(Long(p, "raidType"))), ("size", Size(size)), ("used", Size(used)),
                ("free", Size(Long(p, "sizeFree"))), ("usedPercent", Percent(used, size)), ("subscribed", Size(Long(p, "sizeSubscribed"))),
                ("status", Status(p))));
        }).ConfigureAwait(false);
        await Read("LUNs", StorageApiPolicy.UnityLuns, l =>
        {
            var size = Long(l, "sizeTotal");
            var allocated = Long(l, "sizeAllocated");
            Add(data, "volumes", Row(("name", Text(l, "name")), ("pool", Text(l, "pool.name")), ("size", Size(size)), ("used", Size(allocated)),
                ("usedPercent", Percent(allocated, size)), ("wwn", Text(l, "wwn")), ("thin", YesNo(l, "isThinEnabled")),
                ("snapshotPolicy", Text(l, "snapSchedule.name")), ("replicationTarget", Bool(l, "isReplicationDestination") == true ? Tr("yes") : null),
                ("status", Status(l))));
        }).ConfigureAwait(false);

        // Map initiators via the host ID (names need not be unique).
        var initiators = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await Read(Tr("Host initiators"), StorageApiPolicy.UnityHostInitiators, i =>
        {
            if (Text(i, "parentHost.id") is { } host && Text(i, "initiatorId") is { } id)
                (initiators.TryGetValue(host, out var ids) ? ids : initiators[host] = []).Add(id);
        }).ConfigureAwait(false);
        await Read("Hosts", StorageApiPolicy.UnityHosts, h => Add(data, "hosts", Row(
            ("name", Text(h, "name")), ("type", Text(h, "osType")),
            ("ids", Text(h, "id") is { } hostId && initiators.TryGetValue(hostId, out var ids) ? string.Join(", ", ids) : null),
            ("status", Status(h))))).ConfigureAwait(false);
        await Read(Tr("Mappings"), StorageApiPolicy.UnityHostLuns, m => Add(data, "mappings", Row(
            ("volume", Text(m, "lun.name") ?? (Text(m, "snap.name") is { } snap ? snap + " (Snapshot)" : null)), ("host", Text(m, "host.name")),
            ("lun", Text(m, "hlu"))))).ConfigureAwait(false);

        await Read(Tr("NAS server"), StorageApiPolicy.UnityNasServers, n => Add(data, "svms", Row(
            ("name", Text(n, "name")), ("sp", Text(n, "homeSP.name")), ("pool", Text(n, "pool.name")),
            ("replicationTarget", Bool(n, "isReplicationDestination") == true ? Tr("yes") : null), ("status", Status(n))))).ConfigureAwait(false);
        await Read(Tr("File systems"), StorageApiPolicy.UnityFileSystems, f =>
        {
            var size = Long(f, "sizeTotal");
            var used = Long(f, "sizeUsed");
            Add(data, "filesystems", Row(("name", Text(f, "name")), ("svm", Text(f, "nasServer.name")), ("pool", Text(f, "pool.name")),
                ("size", Size(size)), ("used", Size(used)), ("usedPercent", Percent(used, size)), ("status", Status(f))));
        }).ConfigureAwait(false);
        await Read(Tr("SMB shares"), StorageApiPolicy.UnityCifsShares, x => Add(data, "shares", Row(
            ("name", Text(x, "name")), ("filesystem", Text(x, "filesystem.name")), ("path", Text(x, "path")), ("abe", YesNo(x, "isABEEnabled")),
            ("encryption", YesNo(x, "isEncryptionEnabled")), ("ca", YesNo(x, "isContinuousAvailabilityEnabled")),
            ("comment", Redacted(x, "description"))))).ConfigureAwait(false);
        await Read(Tr("NFS exports"), StorageApiPolicy.UnityNfsShares, x => Add(data, "exports", Row(
            ("name", Text(x, "name")), ("filesystem", Text(x, "filesystem.name")), ("path", Text(x, "path")),
            ("defaultAccess", NfsAccess(Long(x, "defaultAccess"))), ("security", NfsSecurity(Long(x, "minSecurity")))))).ConfigureAwait(false);

        var management = new List<string>();
        await Read(Tr("Management addresses"), StorageApiPolicy.UnityMgmtInterfaces, i =>
        {
            if (Address(i) is { } ip) management.Add(ip);
            Add(data, "interfaces", Interface(i, Tr("Management"), Text(i, "ethernetPort.name")));
        }).ConfigureAwait(false);
        SetText(system, "managementIp", management.Count > 0 ? string.Join(", ", management) : null);
        await Read(Tr("File interfaces"), StorageApiPolicy.UnityFileInterfaces, i =>
            Add(data, "interfaces", Interface(i, Tr("File (NAS)"), Text(i, "nasServer.name")))).ConfigureAwait(false);
        await Read(Tr("iSCSI portals"), StorageApiPolicy.UnityIscsiPortals, i =>
            Add(data, "interfaces", Interface(i, "iSCSI", Text(i, "ethernetPort.name")))).ConfigureAwait(false);
        await Read(Tr("Ethernet ports"), StorageApiPolicy.UnityEthernetPorts, p => Add(data, "ports", Row(
            ("node", Text(p, "storageProcessor.name")), ("name", Text(p, "name")), ("type", "Ethernet"),
            ("speed", Long(p, "speed") is > 0 and long mbit ? (mbit % 1000 == 0 ? $"{mbit / 1000} Gbit/s" : $"{mbit} Mbit/s") : null),
            ("mtu", Text(p, "mtu")), ("link", Bool(p, "isLinkUp") is { } up ? (up ? Tr("connected") : Tr("not connected")) : null),
            ("status", Status(p))))).ConfigureAwait(false);
        await Read(Tr("FC ports"), StorageApiPolicy.UnityFcPorts, p => Add(data, "ports", Row(
            ("node", Text(p, "storageProcessor.name")), ("name", Text(p, "name")), ("type", "Fibre Channel"),
            ("speed", Long(p, "currentSpeed") is > 0 and long gbit ? $"{gbit} Gbit/s" : null), ("wwn", Text(p, "wwn")),
            ("status", Status(p))))).ConfigureAwait(false);

        await Read(Tr("Replication"), StorageApiPolicy.UnityReplication, r => Add(data, "replication", Row(
            ("name", Text(r, "name")), ("partner", Text(r, "remoteSystem.name")), ("role", Role(Long(r, "localRole"))),
            ("lastSync", Text(r, "lastSyncTime")), ("status", Status(r))))).ConfigureAwait(false);
        await Read(Tr("Accounts"), StorageApiPolicy.UnityUsers, u => Add(data, "accounts", Row(
            ("name", Text(u, "name")), ("role", Text(u, "role.id"))))).ConfigureAwait(false);
        await Read(Tr("Licenses"), StorageApiPolicy.UnityLicenses, l => Add(data, "licenses", Row(
            ("name", Text(l, "name")), ("installed", YesNo(l, "isInstalled")), ("valid", YesNo(l, "isValid")),
            ("expiry", Bool(l, "isPermanent") == true ? Tr("perpetual") : Text(l, "expires"))))).ConfigureAwait(false);

        var alerts = new List<JsonElement>();
        await Read(Tr("Alarms"), StorageApiPolicy.UnityAlerts, alerts.Add, complete: false).ConfigureAwait(false);
        // Only active alerts of level Error and worse, newest first (the filter is also in the request).
        foreach (var e in alerts.Where(a => Long(a, "severity") is >= 0 and <= 3 && Long(a, "state") is 0 or 1)
                     .OrderByDescending(a => Text(a, "timestamp"), StringComparer.Ordinal).Take(MaxEvents))
            Add(data, "events", Row(("time", Text(e, "timestamp")), ("severity", Severity(Long(e, "severity"))),
                ("text", Redacted(e, "message")), ("acknowledged", YesNo(e, "isAcknowledged"))));

        await Read("NTP", StorageApiPolicy.UnityNtp, n => SetText(system, "ntpServers", Strings(n, "addresses"))).ConfigureAwait(false);
        await Read("DNS", StorageApiPolicy.UnityDns, d =>
        {
            SetText(system, "dnsServers", Strings(d, "addresses"));
            SetText(system, "dnsDomains", Text(d, "domain"));
        }).ConfigureAwait(false);

        var problems = Problems(data, Str(system, "systemHealth"));
        data["problems"] = problems;
        SetText(system, "health", problems.Count > 0 ? Tr("Problems reported")
            : ctx.Output.Status == Core.Model.CollectStatus.Partial ? null : "OK");

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = Tr("Project list");
        data["api"] = Tr("Unity REST (session, GET only; log off via POST)");
        if (!api.CanLogOut)
            ctx.Output.Warnings.Add(Tr("Log off not possible (Unity sent no valid CSRF token); the session expires by itself"));
        // After an abort (401 in the middle of reading) the partial result remains but does not claim the system.
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Without a system section (e.g. 403), the serial number of the DPE recognizes the same system at a second address.
        var key = "storageapi:" + platform.Id + ":" + (Str(system, "serial") ?? dpeSerial ?? ctx.Target.Address.Trim().ToLowerInvariant());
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

    // ---------- Mapping ----------

    private static JsonObject Enclosure(JsonElement e, string type) => Row(
        ("name", Text(e, "name")), ("type", type), ("model", Text(e, "model")), ("serial", Text(e, "emcSerialNumber")),
        ("part", Text(e, "emcPartNumber")), ("status", Status(e)));

    private static JsonObject Part(JsonElement h, string type) => Row(
        ("name", Text(h, "name")), ("type", type), ("model", Text(h, "model")), ("serial", Text(h, "emcSerialNumber")), ("status", Status(h)));

    private static JsonObject Interface(JsonElement i, string kind, string? owner) => Row(
        ("name", Text(i, "name")), ("ip", Address(i)), ("gateway", Text(i, "gateway")), ("vlan", Long(i, "vlanId") is > 0 and long v ? v.ToString(Inv) : null),
        ("services", kind), ("owner", owner));

    /// <summary>Address with prefix (IPv4 from the netmask, IPv6 from v6PrefixLength).</summary>
    private static string? Address(JsonElement i)
    {
        if (Text(i, "ipAddress") is not { } ip) return null;
        if (Long(i, "v6PrefixLength") is > 0 and long v6 && ip.Contains(':')) return $"{ip}/{v6}";
        if (Text(i, "netmask") is { } mask && System.Net.IPAddress.TryParse(mask, out var m) && m.GetAddressBytes().Length == 4)
        {
            var bits = m.GetAddressBytes().Sum(b => System.Numerics.BitOperations.PopCount(b));
            return $"{ip}/{bits}";
        }
        return ip;
    }

    /// <summary>Status from "health.value", plus "replacement needed" if the system reports it.</summary>
    private static string? Status(JsonElement e)
    {
        var health = Health(e);
        return Bool(e, "needsReplacement") == true ? Join(", ", health, Tr("replacement required")) : health;
    }

    private static string? Health(JsonElement e) => Long(e, "health.value") switch
    {
        null => null,
        0 => Tr("unknown"),
        5 => "OK",
        7 => Tr("OK with note"),
        10 => Tr("degraded"),
        15 => Tr("minor failure"),
        20 => Tr("major failure"),
        25 => Tr("critical"),
        30 => Tr("non-recoverable"),
        var v => Tr($"status {v}"),
    };

    /// <summary>States that the system itself reports as errors (from "degraded", value 10).</summary>
    private static HashSet<string> GoodHealth => GoodHealthByLanguage.Value;

    private static readonly PerLanguage<HashSet<string>> GoodHealthByLanguage = new(() => new(StringComparer.Ordinal) { "OK", Tr("OK with note"), Tr("unknown") });

    internal static string? Severity(long? value) => value switch
    {
        0 => Tr("emergency"),
        1 => "Alarm",
        2 => Tr("Critical"),
        3 => Tr("Error"),
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Tier(long? value) => value switch
    {
        10 => "Extreme Performance (SSD)",
        20 => "Performance (SAS)",
        30 => "Capacity (NL-SAS)",
        null or 0 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Raid(long? value) => value switch
    {
        1 => "RAID 5",
        2 => "RAID 0",
        3 => "RAID 1",
        4 => "RAID 3",
        7 => "RAID 10",
        10 => "RAID 6",
        12 => Tr("mixed"),
        48879 => Tr("automatic"),
        null or 0 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? NfsAccess(long? value) => value switch
    {
        0 => Tr("no access"),
        1 => Tr("read access only"),
        2 => Tr("read and write"),
        3 => "Root",
        4 => Tr("read-only, root"),
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? NfsSecurity(long? value) => value switch
    {
        0 => "Sys",
        1 => "Kerberos",
        2 => Tr("Kerberos with integrity"),
        3 => Tr("Kerberos with encryption"),
        null => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? Role(long? value) => value switch
    {
        0 => Tr("Source"),
        1 => Tr("Target"),
        2 => "Loopback",
        3 => Tr("local"),
        null or 4 => null,
        var v => v.Value.ToString(Inv),
    };

    private static string? YesNo(JsonElement e, string path) => Bool(e, path) is { } b ? (b ? Tr("yes") : Tr("no")) : null;

    // ---------- Problems reported by the system (no thresholds of our own) ----------

    internal static JsonArray Problems(JsonObject data, string? systemHealth)
    {
        var problems = new List<string>();
        if (systemHealth is { } h && !GoodHealth.Contains(h)) problems.Add(Tr($"Overall system status: {h}"));
        void Check(string array, string what, string nameKey)
        {
            var found = data[array]!.AsArray().Where(x => Str(x, "status") is { } s && !GoodHealth.Contains(s)).ToList();
            if (found.Count == 0) return;
            var names = string.Join(", ", found.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, "status")})"));
            problems.Add(Tr($"{found.Count} {what} not OK: {names}{(found.Count > 5 ? " …" : "")}"));
        }
        Check("controllers", Tr("storage processor(s)"), "name");
        Check("shelves", Tr("Enclosure"), "name");
        Check("hardware", Tr("hardware component(s)"), "name");
        Check("disks", Tr("drive(s)"), "location");
        Check("pools", "Pool(s)", "name");
        Check("volumes", "LUN(s)", "name");
        Check("svms", Tr("NAS server"), "name");
        Check("filesystems", Tr("file system(s)"), "name");
        Check("replication", Tr("replication(s)"), "name");
        var events = data["events"]!.AsArray();
        if (events.Count > 0)
            problems.Add(Tr($"{events.Count} active alarms of severity Error or worse (see the Alarms section)"));
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }
}
