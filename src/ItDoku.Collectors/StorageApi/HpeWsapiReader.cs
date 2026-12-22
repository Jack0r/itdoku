using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// HPE 3PAR, Primera and Alletra 9000/MP via WSAPI v1 into the storage system model: system (version, nodes online, capacity,
/// licenses), CPGs, volumes (base volumes only, snapshots counted), hosts with initiators, host sets, LUN mappings (VLUN
/// templates), ports, drives, Remote Copy, accounts and events of the last 24 hours. Only named fields are taken over (WSAPI
/// has no field selection; the reader never reads the CHAP secrets of the hosts). WSAPI v1 reports no status of nodes,
/// enclosures, power supplies or fans: therefore there is no "OK". Values and numbers according to the HPE manuals; nothing has
/// been verified on a real system.
/// </summary>
internal static class HpeWsapiReader
{
    private static readonly string[] ListKeys =
    [
        "pools", "volumes", "hosts", "hostSets", "mappings", "ports", "disks", "replication", "rcTargets", "rcLinks", "accounts", "licenses", "events",
    ];

    /// <summary>At most this many events go into the document (the newest).</summary>
    internal const int MaxEvents = 50;

    private const long MiB = 1024 * 1024;

    public static async Task ReadAsync(CollectContext ctx, SafeHpeApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();

        // Detection and logon outside a section: a foreign service or a rejection ends the job.
        ctx.Step(Tr("Detect (without password)"));
        await api.IdentifyAsync(ct).ConfigureAwait(false);
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();

        // complete: false for lists that deliberately show only an excerpt (events). quiet: a missing section that only
        // provides auxiliary data (persona names) is not worth a hint.
        async Task Read(string what, string request, Action<JsonElement> map, bool complete = true, bool quiet = false)
        {
            await ctx.SectionAsync(Tr($"Read {what}"), async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(request, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    // Without a license (e.g. Remote Copy) nothing is missing that would exist: not a partial result.
                    if (problem == SafeHpeApi.UnlicensedProblem)
                    {
                        SetText(system, "unlicensed", Join(", ", Str(system, "unlicensed"), what));
                        return;
                    }
                    if (quiet) return;
                    ctx.Output.Warnings.Add($"{what}: {problem}");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                if (reply.Truncated && complete)
                {
                    ctx.Output.Warnings.Add(Tr($"{what}: fewer entries returned than reported; only those returned were used"));
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                }
                map(reply.Body!.Value);
            }).ConfigureAwait(false);
        }

        await Read("System", StorageApiPolicy.HpeSystem, s => System(data, system, s)).ConfigureAwait(false);
        string? wsapi = api.Version;
        await Read(Tr("WSAPI configuration"), StorageApiPolicy.HpeWsapiConfiguration, w => wsapi = Text(w, "version") ?? wsapi, quiet: true).ConfigureAwait(false);
        await Read("CPGs", StorageApiPolicy.HpeCpgs, b => Each(b, c => Add(data, "pools", Cpg(c)))).ConfigureAwait(false);
        var snapshots = 0;
        await Read("Volumes", StorageApiPolicy.HpeVolumes, b => Each(b, v =>
        {
            // Only the customers' base volumes; virtual copies (snapshots, copyType 3) are only counted, system volumes (e.g.
            // for deduplication) are omitted. Physical copies (copyType 2) are separate, full volumes and are in the table.
            if (Long(v, "copyType") == 3)
            {
                snapshots++;
                return;
            }
            if (Bool(v, "policies.system") == true) return;
            Add(data, "volumes", Volume(v));
        })).ConfigureAwait(false);
        if (snapshots > 0) system["snapshots"] = snapshots.ToString(Inv);

        var personas = new Dictionary<long, string>();
        await Read(Tr("Host personas"), StorageApiPolicy.HpeHostPersonas, b => Each(b, p =>
        {
            if ((Long(p, "wsapiAssignedId") ?? Long(p, "id")) is { } id && Text(p, "name") is { } name) personas[id] = name;
        }), quiet: true).ConfigureAwait(false);
        await Read("Hosts", StorageApiPolicy.HpeHosts, b => Each(b, h => Add(data, "hosts", Host(h, personas)))).ConfigureAwait(false);
        await Read("Host-Sets", StorageApiPolicy.HpeHostSets, b => Each(b, h => Add(data, "hostSets", Row(
            ("name", Text(h, "name")), ("domain", Text(h, "domain")), ("members", Strings(h, "setmembers")),
            ("comment", Redacted(h, "comment")))))).ConfigureAwait(false);
        await Read(Tr("LUN mappings"), StorageApiPolicy.HpeVluns, b => Vluns(data, b)).ConfigureAwait(false);
        await Read("Ports", StorageApiPolicy.HpePorts, b => Each(b, p => Add(data, "ports", Port(p)))).ConfigureAwait(false);
        await Read(Tr("Drives"), StorageApiPolicy.HpeDisks, b => Each(b, d => Add(data, "disks", Disk(d)))).ConfigureAwait(false);

        await Read("Remote Copy", StorageApiPolicy.HpeRemoteCopy, r => SetText(system, "remoteCopy", Join(", ",
            Enum(r, "mode", RcMode), Enum(r, "status", RcStatus)))).ConfigureAwait(false);
        // Without a license for Remote Copy, targets, groups and links deliver nothing either: do not ask.
        var rcLicensed = Str(system, "unlicensed") is not { } unlicensed || !unlicensed.Split(", ").Contains("Remote Copy");
        if (rcLicensed) await Read(Tr("Remote Copy targets"), StorageApiPolicy.HpeRemoteCopyTargets, b => Each(b, t => Add(data, "rcTargets", Row(
            ("name", Text(t, "name")), ("type", Enum(t, "type", RcTargetType)), ("partner", Text(t, "systemName") ?? Text(t, "remoteName")),
            ("status", Enum(t, "status", RcTargetStatus)), ("quorum", Enum(t, "quorumStatus", QuorumStatus)))))).ConfigureAwait(false);
        if (rcLicensed) await Read(Tr("Remote Copy groups"), StorageApiPolicy.HpeRemoteCopyGroups, b => Each(b, g => RcGroup(data, g))).ConfigureAwait(false);
        if (rcLicensed) await Read(Tr("Remote Copy links"), StorageApiPolicy.HpeRemoteCopyLinks, b => Each(b, l => Add(data, "rcLinks", Row(
            ("target", Text(l, "targetName")), ("name", Text(l, "name")), ("address", Text(l, "address")), ("port", PortPos(l, "portPos")),
            ("status", Enum(l, "status", RcLinkStatus)))))).ConfigureAwait(false);

        await Read(Tr("Accounts"), StorageApiPolicy.HpeUsers, b => Each(b, u => Add(data, "accounts", Row(
            ("name", Text(u, "name") ?? Text(u, "username")),
            ("role", string.Join(", ", Items(u, "privileges").Select(p => Join(": ", Text(p, "domain"), Text(p, "role"))).Where(x => x is not null))
                is { Length: > 0 } r ? r : null))))).ConfigureAwait(false);

        var events = new List<JsonElement>();
        await Read(Tr("Events"), StorageApiPolicy.HpeEvents, b => Each(b, events.Add), complete: false).ConfigureAwait(false);
        // Only fatal, critical and major, newest first; all are counted, the newest MaxEvents are shown.
        var serious = events.Where(e => Long(e, "severity") is >= 1 and <= 3).ToList();
        if (serious.Count > MaxEvents) data["eventsTotal"] = serious.Count;
        foreach (var e in serious.OrderByDescending(e => Long(e, "timeSecs") ?? 0).ThenByDescending(e => Text(e, "time"), StringComparer.Ordinal).Take(MaxEvents))
            Add(data, "events", Row(("time", Text(e, "time")), ("severity", Enum(e, "severity", Severity)),
                ("node", Join(" ", Enum(e, "resource", Resource), Text(e, "resourceName"))), ("text", Redacted(e, "description"))));

        var problems = Problems(data, system);
        data["problems"] = problems;
        // Never "OK": WSAPI v1 reports no status of the hardware (nodes, enclosures, power supplies, fans, batteries).
        SetText(system, "health", problems.Count > 0 ? Tr("Problems reported") : null);

        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = Tr("Project list");
        data["api"] = Tr($"HPE WSAPI{(wsapi is null ? "" : " " + wsapi)} (session, GET only; log off via DELETE)");
        // After an abort (session ended) the partial result remains but does not claim the system.
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // One key for both platform IDs: the same system entered under 3par and alletra is still one system.
        var key = "storageapi:hpe-wsapi:" + (Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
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

    /// <summary>Entries of a collection ({"total":…,"members":[…]}).</summary>
    private static void Each(JsonElement body, Action<JsonElement> map)
    {
        foreach (var member in Items(body, "members")) map(member);
    }

    // ---------- Mapping ----------

    private static void System(JsonObject data, JsonObject system, JsonElement s)
    {
        SetText(system, "name", Text(s, "name"));
        SetText(system, "model", Text(s, "model"));
        SetText(system, "serial", Text(s, "serialNumber"));
        SetText(system, "firmware", Join(" ", Text(s, "systemVersion"), Text(s, "patches") is { } p ? Tr($"(Patches: {p})") : null));
        SetText(system, "managementIp", Text(s, "IPv4Addr") ?? Text(s, "IPv6Addr"));
        SetText(system, "location", Redacted(s, "location"));
        SetText(system, "contact", Join(", ", Redacted(s, "owner"), Redacted(s, "contact")));
        SetText(system, "timezone", Text(s, "timeZone"));
        SetText(system, "syslog", Text(s, "parameters.remoteSyslogHost"));
        var total = Long(s, "totalNodes");
        var online = At(s, "onlineNodes") is { ValueKind: JsonValueKind.Array } nodes ? nodes.GetArrayLength() : (int?)null;
        if (total is > 0) SetText(system, "nodes", online is { } o ? Tr($"{o.ToString(Inv)} of {total.Value.ToString(Inv)} online") : total.Value.ToString(Inv));
        if (total is > 0 && online is { } on && on < total) system["nodesMissing"] = (total.Value - on).ToString(Inv);
        var capacity = Long(s, "totalCapacityMiB");
        var free = Long(s, "freeCapacityMiB");
        SetText(system, "capacity", Join(", ", Mib(capacity) is { } t ? Tr($"{t} total") : null, Mib(free) is { } f ? Tr($"{f} free") : null));
        if (Long(s, "failedCapacityMiB") is > 0 and var failed) SetText(system, "failedCapacity", Mib(failed));
        foreach (var l in Items(s, "licenseInfo.licenses"))
            Add(data, "licenses", Row(("name", Text(l, "name")),
                ("expiry", Text(l, "expiryTime8601") ?? (Long(l, "expiryTimeSec") is { } sec ? Expiry(sec) : Tr("perpetual")))));
    }

    /// <summary>Expiry from seconds since 1970 (UTC) if the system does not deliver the ISO value.</summary>
    private static string? Expiry(long seconds)
    {
        if (seconds is < 0 or > 253402300799) return null;
        return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", Inv);
    }

    private static JsonObject Cpg(JsonElement c)
    {
        var size = Long(c, "totalSpaceMiB");
        var free = Long(c, "freeSpaceMiB");
        var used = size is { } s && free is { } f && f <= s ? s - f : Sum(Long(c, "UsrUsage.usedMiB"), Long(c, "SAUsage.usedMiB"), Long(c, "SDUsage.usedMiB"));
        size ??= Sum(Long(c, "UsrUsage.totalMiB"), Long(c, "SAUsage.totalMiB"), Long(c, "SDUsage.totalMiB"));
        var volumes = Sum(Long(c, "numFPVVs"), Long(c, "numTPVVs"), Long(c, "numTDVVs"));
        return Row(("name", Text(c, "name")), ("domain", Text(c, "domain")), ("size", Mib(size)), ("used", Mib(used)), ("free", Mib(free)),
            ("usedPercent", Percent(used, size)), ("volumes", volumes?.ToString(Inv)), ("status", Enum(c, "state", State)));
    }

    private static JsonObject Volume(JsonElement v)
    {
        var size = Long(v, "sizeMiB");
        var used = Long(v, "totalUsedMiB") ?? Long(v, "userSpace.usedMiB");
        var efficiency = Join(", ", Long(v, "deduplicationState") == 1 ? Tr("Deduplication") : null,
            Long(v, "compressionState") is 1 or 5 or 6 ? Tr("Compression") : null);
        var type = Join(", ", Enum(v, "provisioningType", Provisioning), Long(v, "copyType") == 2 ? Tr("physical copy") : null);
        return Row(("name", Text(v, "name")), ("pool", Text(v, "userCPG")), ("type", type),
            ("size", Mib(size)), ("used", Mib(used)), ("usedPercent", Percent(used, size)), ("wwn", Text(v, "wwn")), ("efficiency", efficiency),
            ("replication", Text(v, "rcopyGroup")), ("status", Enum(v, "state", State)));
    }

    private static JsonObject Host(JsonElement h, Dictionary<long, string> personas)
    {
        // FC WWN is "WWN" according to the manual, "wwn" in older clients: both.
        var ids = Items(h, "FCPaths").Select(p => Text(p, "WWN") ?? Text(p, "wwn"))
            .Concat(Items(h, "iSCSIPaths").Select(p => Text(p, "name")));
        var chap = Join(", ", Bool(h, "initiatorChapEnabled") == true ? "Initiator" : null, Bool(h, "targetChapEnabled") == true ? Tr("Target") : null);
        // Only whether CHAP is active; ITDoku takes over neither names nor the encrypted secrets.
        if (chap is null && (Bool(h, "initiatorChapEnabled") is not null || Bool(h, "targetChapEnabled") is not null)) chap = Tr("no");
        return Row(("name", Text(h, "name")), ("domain", Text(h, "domain")),
            ("type", Long(h, "persona") is { } p ? personas.GetValueOrDefault(p, "Persona " + p.ToString(Inv)) : null),
            ("os", Text(h, "descriptors.os")), ("ids", JoinDistinct(ids)), ("chap", chap));
    }

    /// <summary>
    /// LUN mappings: the VLUN templates (active = false) are the configuration; active VLUNs exist per path. Without templates
    /// in the response, the active ones, one row per volume, host and LUN with all ports.
    /// </summary>
    private static void Vluns(JsonObject data, JsonElement body)
    {
        var all = Items(body, "members").ToList();
        var templates = all.Where(v => Bool(v, "active") == false).ToList();
        if (templates.Count > 0)
        {
            foreach (var row in templates.Select(v => Row(("volume", Text(v, "volumeName")), ("host", Text(v, "hostname")), ("lun", Text(v, "lun")),
                         ("port", PortPos(v, "portPos")), ("type", Enum(v, "type", VlunType))))
                         .DistinctBy(r => (Str(r, "volume"), Str(r, "host"), Str(r, "lun"), Str(r, "port"))))
                Add(data, "mappings", row);
            return;
        }
        foreach (var group in all.GroupBy(v => (Text(v, "volumeName"), Text(v, "hostname"), Text(v, "lun"))))
            Add(data, "mappings", Row(("volume", group.Key.Item1), ("host", group.Key.Item2), ("lun", group.Key.Item3),
                ("port", JoinDistinct(group.Select(v => PortPos(v, "portPos")))), ("type", Enum(group.First(), "type", VlunType))));
    }

    private static JsonObject Port(JsonElement p) => Row(
        ("name", PortPos(p, "portPos")), ("label", Text(p, "label")), ("mode", Enum(p, "mode", PortMode)), ("type", Enum(p, "type", PortType)),
        ("protocol", Enum(p, "protocol", Protocol)), ("wwn", Text(p, "portWWN")),
        ("ip", Text(p, "IPAddr") ?? Text(p, "iSCSIPortInfo.ipAddr")), ("status", Enum(p, "linkState", LinkState)),
        ("failover", Enum(p, "failoverState", Failover)));

    private static JsonObject Disk(JsonElement d)
    {
        var position = Join(":", Text(d, "position.cage"), Text(d, "position.slot"), Text(d, "position.diskPos"));
        return Row(("location", position), ("type", Join(" ", Enum(d, "protocol", DiskProtocol), Enum(d, "mediaType", Media))),
            ("size", Mib(Long(d, "totalSizeMiB"))), ("rpm", Long(d, "RPM") is > 0 and long rpm ? rpm.ToString(Inv) : null),
            ("model", Join(" ", Text(d, "manufacturer"), Text(d, "model"))), ("serial", Text(d, "serialNumber")), ("firmware", Text(d, "fwVersion")),
            ("status", Enum(d, "state", DiskState)));
    }

    private static void RcGroup(JsonObject data, JsonElement g)
    {
        var targets = Items(g, "targets").ToList();
        // One row per target (a group can replicate to several systems).
        foreach (var t in targets.Count > 0 ? targets : [default])
            Add(data, "replication", Row(("name", Text(g, "name")), ("role", Enum(g, "role", RcRole)),
                ("partner", t.ValueKind == JsonValueKind.Object ? Text(t, "targetName") : null),
                ("mode", t.ValueKind == JsonValueKind.Object ? Enum(t, "mode", RcGroupMode) : null),
                ("lastSync", t.ValueKind == JsonValueKind.Object ? Text(t, "groupLastSyncTime") : null),
                ("volumes", Items(g, "volumes").Count().ToString(Inv)),
                ("status", t.ValueKind == JsonValueKind.Object ? Enum(t, "state", RcGroupState) : null)));
    }

    private static string? PortPos(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.Object } p ? Join(":", Text(p, "node"), Text(p, "slot"), Text(p, "cardPort")) : null;

    private static string? Mib(long? mib) => mib is >= 0 ? Size(mib.Value * MiB) : null;

    private static long? Sum(params long?[] values) => values.All(v => v is null) ? null : values.Sum(v => v ?? 0);

    /// <summary>Number of an enumeration value as text; unknown values remain readable as a number.</summary>
    private static string? Enum(JsonElement e, string path, IReadOnlyDictionary<long, string> names) =>
        Long(e, path) is { } n ? names.GetValueOrDefault(n, Tr($"value {n.ToString(Inv)}")) : null;

    // ---------- Numbers according to the WSAPI manual (99 or 999 means "not recognized by the server") ----------

    internal static Dictionary<long, string> State => StateByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> StateByLanguage = new(() => new() { [1] = "normal", [2] = Tr("degraded"), [3] = Tr("down"), [99] = Tr("unknown") });

    private static Dictionary<long, string> Provisioning => ProvisioningByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> ProvisioningByLanguage = new(() => new()
    {
        [1] = Tr("full"), [2] = "thin", [3] = "Snapshot", [4] = "Peer", [5] = Tr("unknown"), [6] = Tr("thin, deduplicated"), [7] = Tr("Deduplication storage"),
    });

    private static Dictionary<long, string> PortMode => PortModeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> PortModeByLanguage = new(() => new() { [1] = Tr("suspended"), [2] = "Target", [3] = "Initiator", [4] = "Peer" });

    private static Dictionary<long, string> PortType => PortTypeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> PortTypeByLanguage = new(() => new()
    {
        [1] = "Host", [2] = Tr("Drives"), [3] = Tr("free"), [4] = "iPort", [5] = "Remote Copy (FC)", [6] = "Peer", [7] = "Remote Copy (IP)",
        [8] = "iSCSI", [9] = "CNA", [10] = Tr("File services"),
    });

    private static readonly Dictionary<long, string> Protocol = new() { [1] = "FC", [2] = "iSCSI", [3] = "FCoE", [4] = "IP", [5] = "SAS", [6] = "NVMe" };

    internal static Dictionary<long, string> LinkState => LinkStateByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> LinkStateByLanguage = new(() => new()
    {
        [1] = Tr("waiting for configuration"), [2] = Tr("waiting for ALPA"), [3] = Tr("waiting for login"), [4] = Tr("ready"), [5] = Tr("no signal"),
        [6] = Tr("Error"), [7] = Tr("unknown (XXX)"), [8] = Tr("not participating"), [9] = Tr("Memory dump"), [10] = "offline", [11] = Tr("firmware failed"),
        [12] = Tr("waiting for reset"), [13] = Tr("DHCP in progress"), [14] = Tr("reset pending"), [15] = Tr("new"), [16] = Tr("disabled"), [17] = Tr("off"),
        [18] = Tr("down"), [19] = Tr("being removed"),
    });

    internal static Dictionary<long, string> Failover => FailoverByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> FailoverByLanguage = new(() => new()
    {
        [1] = Tr("no failover"), [2] = Tr("failover pending"), [3] = Tr("taken over by partner"), [4] = Tr("taking over partner"), [5] = Tr("active, partner off"),
        [6] = Tr("active, partner failed"), [7] = Tr("failback pending"),
    });

    internal static Dictionary<long, string> DiskState => DiskStateByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> DiskStateByLanguage = new(() => new()
    {
        [1] = "normal", [2] = Tr("degraded"), [3] = Tr("new"), [4] = Tr("down"), [99] = Tr("unknown"),
    });

    private static Dictionary<long, string> Media => MediaByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> MediaByLanguage = new(() => new()
    {
        [1] = "HDD", [2] = "SSD (SLC)", [3] = "SSD (MLC)", [4] = "SSD (cMLC)", [5] = "SCM (3DX)", [6] = "SSD (QLC)", [99] = Tr("unknown"),
    });

    private static Dictionary<long, string> DiskProtocol => DiskProtocolByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> DiskProtocolByLanguage = new(() => new() { [1] = "FC", [2] = "SATA", [3] = "SAS", [4] = "NVMe", [99] = Tr("unknown") });

    private static Dictionary<long, string> VlunType => VlunTypeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> VlunTypeByLanguage = new(() => new()
    {
        [1] = Tr("empty"), [2] = "Port", [3] = "Host", [4] = Tr("Host and port"), [5] = "Host-Set",
    });

    private static Dictionary<long, string> RcMode => RcModeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcModeByLanguage = new(() => new() { [1] = Tr("not set up"), [2] = Tr("started"), [3] = Tr("stopped") });

    private static Dictionary<long, string> RcStatus => RcStatusByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcStatusByLanguage = new(() => new()
    {
        [1] = "normal", [2] = Tr("starting"), [3] = Tr("shutting down"), [4] = Tr("being activated"), [5] = Tr("being deactivated"), [6] = Tr("invalid"),
        [7] = Tr("node starting"), [8] = Tr("Update in progress"),
    });

    private static Dictionary<long, string> RcTargetType => RcTargetTypeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcTargetTypeByLanguage = new(() => new() { [0] = Tr("unknown"), [1] = "IP", [2] = "FC" });

    internal static Dictionary<long, string> RcTargetStatus => RcTargetStatusByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcTargetStatusByLanguage = new(() => new()
    {
        [1] = Tr("disabled"), [2] = Tr("new"), [3] = Tr("ready"), [4] = Tr("not supported"), [5] = Tr("faulty"), [6] = Tr("down"), [99] = Tr("unknown"),
    });

    private static Dictionary<long, string> QuorumStatus => QuorumStatusByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> QuorumStatusByLanguage = new(() => new()
    {
        [1] = Tr("not set up"), [2] = Tr("being set up"), [3] = Tr("Standing by"), [4] = Tr("active"), [5] = "Failsafe", [6] = "Failover",
        [7] = Tr("restarting"), [99] = Tr("unknown"),
    });

    private static Dictionary<long, string> RcRole => RcRoleByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcRoleByLanguage = new(() => new()
    {
        [1] = Tr("primary"), [2] = Tr("secondary"), [3] = Tr("primary (reversed)"), [4] = Tr("secondary (reversed)"),
    });

    // According to the manual 2 and 3 are both periodic (3 = "periodic, old" of older versions); ITDoku does not distinguish
    // them.
    private static Dictionary<long, string> RcGroupMode => RcGroupModeByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcGroupModeByLanguage = new(() => new() { [1] = Tr("synchronous"), [2] = Tr("periodic"), [3] = Tr("periodic"), [4] = Tr("asynchronous") });

    internal static Dictionary<long, string> RcGroupState => RcGroupStateByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcGroupStateByLanguage = new(() => new()
    {
        [1] = Tr("new"), [2] = Tr("starting"), [3] = Tr("started"), [4] = Tr("restarting"), [5] = Tr("stopped"), [6] = Tr("backup"), [7] = "Failsafe",
        [8] = Tr("unknown"), [9] = Tr("logging (connection lost)"),
    });

    internal static Dictionary<long, string> RcLinkStatus => RcLinkStatusByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> RcLinkStatusByLanguage = new(() => new()
    {
        [1] = Tr("not started"), [2] = Tr("starting"), [3] = Tr("active"), [4] = Tr("interrupted"), [5] = Tr("ended"), [7] = Tr("degraded"),
        [8] = Tr("runtime warning"),
    });

    private static Dictionary<long, string> Severity => SeverityByLanguage.Value;

    private static readonly PerLanguage<Dictionary<long, string>> SeverityByLanguage = new(() => new()
    {
        [1] = "Fatal", [2] = Tr("Critical"), [3] = Tr("Major"), [4] = Tr("Minor"), [5] = Tr("degraded"), [6] = "Information", [7] = "Debug", [99] = Tr("unknown"),
    });

    private static readonly Dictionary<long, string> Resource = new() { [2] = "VLUN", [3] = "Port", [4] = "Volume" };

    // ---------- Problems reported by the system (no thresholds of our own) ----------

    // Properties, not fields: the texts depend on the language of the run.
    private static HashSet<string> BadState => [State[2], State[3]];
    private static HashSet<string> BadLink => [LinkState[6], LinkState[11], LinkState[18]];
    private static HashSet<string> BadFailover => [Failover[3], Failover[5], Failover[6]];
    // "new" means inserted, not yet in use: not a problem.
    private static HashSet<string> BadDisk => [DiskState[2], DiskState[4]];
    private static HashSet<string> BadRcTarget => [RcTargetStatus[5], RcTargetStatus[6]];
    private static HashSet<string> BadRcGroup => [RcGroupState[5], RcGroupState[7], RcGroupState[8], RcGroupState[9]];
    private static HashSet<string> BadRcLink => [RcLinkStatus[4], RcLinkStatus[5], RcLinkStatus[7], RcLinkStatus[8]];

    internal static JsonArray Problems(JsonObject data, JsonObject system)
    {
        var problems = new List<string>();
        void Check(string array, string field, Func<string, bool> bad, string what, string nameKey)
        {
            var found = data[array]!.AsArray().Where(x => Str(x, field) is { } s && bad(s)).ToList();
            if (found.Count == 0) return;
            var names = string.Join(", ", found.Take(5).Select(x => $"{Str(x, nameKey) ?? "?"} ({Str(x, field)})"));
            problems.Add(Tr($"{found.Count} {what} not OK: {names}{(found.Count > 5 ? " …" : "")}"));
        }
        if (Str(system, "nodesMissing") is { } missing) problems.Add(Tr($"{missing} node(s) not online ({Str(system, "nodes")})"));
        if (Str(system, "failedCapacity") is { } failed) problems.Add(Tr($"failed capacity: {failed}"));
        Check("pools", "status", BadState.Contains, "CPG(s)", "name");
        Check("volumes", "status", BadState.Contains, Tr("volume(s)"), "name");
        Check("disks", "status", BadDisk.Contains, Tr("drive(s)"), "location");
        Check("ports", "status", BadLink.Contains, "Port(s)", "name");
        Check("ports", "failover", BadFailover.Contains, Tr("port(s) in failover"), "name");
        Check("rcTargets", "status", BadRcTarget.Contains, Tr("Remote Copy target(s)"), "name");
        Check("replication", "status", BadRcGroup.Contains, Tr("Remote Copy group(s)"), "name");
        Check("rcLinks", "status", BadRcLink.Contains, Tr("Remote Copy link(s)"), "target");
        var shown = data["events"]!.AsArray().Count;
        var total = data["eventsTotal"]?.GetValue<int>() ?? shown;
        if (total > 0)
            problems.Add(Tr($"{total} events of severity Fatal, Critical or Major in the last 24 hours "
                            + $"{(total > shown ? Tr($"(the latest {shown} in the Events section)") : Tr("(see the Events section)"))}"));
        return new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
    }
}
