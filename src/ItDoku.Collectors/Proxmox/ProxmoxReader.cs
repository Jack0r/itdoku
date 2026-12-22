using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Proxmox;

/// <summary>
/// Reads a Proxmox VE node and, if it belongs to a cluster, the whole cluster (the API of each node returns all of it). Result
/// under "proxmox": cluster, nodes with network and subscription, storage, guests (VMs and containers) with disks, network
/// cards and snapshots, backup and replication jobs.
/// Only fixed named fields are taken from configurations: never cipassword, sshkeys, args, hookscript, env.
/// </summary>
internal static partial class ProxmoxReader
{
    /// <summary>Key under which the job that read a cluster names itself to the other nodes.</summary>
    internal const string ReadByKey = "proxmox.readBy";

    /// <summary>Guests with configuration and snapshots (two requests each); beyond that only the overview from the resource
    /// list.</summary>
    internal const int MaxGuestDetails = 2000;
    internal const int MaxNodes = 64;
    // Upper limits against a device that sends endless lists; real environments are far below.
    internal const int MaxGuests = 10_000;
    internal const int MaxStorages = 4096;
    internal const int MaxSnapshotsPerGuest = 500;
    internal const int MaxInterfacesPerNode = 256;
    internal const int MaxJobs = 1000;
    /// <summary>Names from the API in hint texts (Proxmox allows at most 15 characters for clusters).</summary>
    private const int MaxNameInText = 64;

    /// <summary>IPv6 in brackets, a zone ID ("fe80::1%12") with "%25" as in RFC 6874.</summary>
    internal static Uri BaseUri(string address, int port = ProxmoxFingerprints.Port) =>
        new($"https://{(address.Contains(':') ? $"[{address.Replace("%", "%25", StringComparison.Ordinal)}]" : address)}:{port}/api2/json/");

    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile token, Uri baseUri, CancellationToken ct)
    {
        // Device accounts: a token is only valid in its cluster; being rejected by another one does not disable it for the run.
        using var http = new SafeHttp(ctx.Transport, HttpWritePolicy.ReadOnly, token, ctx.Target.Address, deviceAccounts: true);
        var api = new Api(http, baseUri, ct);

        ctx.Step(Tr("Log on (API token)"));
        var version = await api.GetAsync("version").ConfigureAwait(false);
        // As with vSphere, no MarkAuthenticated: the certificate is unverified on first contact.
        ctx.MarkLoginAccepted();

        ctx.Step(Tr("Read cluster state"));
        var status = Items(await api.GetAsync("cluster/status").ConfigureAwait(false)).ToList();
        var clusterEntry = status.FirstOrDefault(e => Str(e, "type") == "cluster");
        // Sorted before truncating: every node of the same cluster should form the same entries and therefore the same key.
        var allNodes = status.Where(e => Str(e, "type") == "node" && NodeName(Str(e, "name")) is not null)
            .OrderBy(e => Str(e, "name"), StringComparer.OrdinalIgnoreCase).ToList();
        var nodeEntries = allNodes.Take(MaxNodes).ToList();
        var localNode = Str(nodeEntries.FirstOrDefault(e => Bool(e, "local") == true), "name");
        var clusterName = Str(clusterEntry, "name");
        // Key for "already read": a cluster with name, node names and addresses (identically named clusters at the same
        // customer are rare but possible); a single server with the address it was found at, not with its name: two standalone
        // servers are often both called "pve" out of the box.
        var key = clusterName is not null
            ? "proxmox:cluster:" + clusterName + ":" + string.Join(",", nodeEntries.Select(e => Str(e, "name") + "=" + Str(e, "ip")))
            : "proxmox:node:" + ctx.Target.Address;

        var raw = new JsonObject();
        var read = await ctx.OnceAsync(key, async () =>
        {
            ctx.Output.Data["proxmox"] = raw;
            raw["identity"] = key;
            raw["about"] = new JsonObject
            {
                ["version"] = Str(version, "version"),
                ["release"] = Str(version, "release"),
                ["readVia"] = localNode,
            };
            raw["cluster"] = clusterEntry is null ? null : new JsonObject
            {
                ["name"] = clusterName,
                ["nodes"] = Num(clusterEntry, "nodes"),
                ["quorate"] = Bool(clusterEntry, "quorate"),
                ["configVersion"] = Num(clusterEntry, "version"),
            };
            // Here, not earlier: a job "documented elsewhere" should not carry the hint.
            if (allNodes.Count > MaxNodes) Warn(ctx, Tr($"More than {MaxNodes} nodes: only the first {MaxNodes} included"));
            // Only a complete core counts as "read": if the resource list is missing, the next node tries.
            // The same without quorum: a separated node reports the same cluster but sees the others as offline; then another
            // node should read (the document shows the better state).
            var complete = await ReadAllAsync(ctx, api, raw, nodeEntries).ConfigureAwait(false) && Bool(clusterEntry, "quorate") != false;
            // Replace: after a discarded attempt, the hint should name the node that actually read.
            if (complete) ctx.Publish(ReadByKey, key, replace: true);
            return complete;
        }).ConfigureAwait(false);

        if (!read)
        {
            // Another job has already read this cluster.
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? Tr("another node");
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add(clusterName is not null
                ? Tr($"Documented via cluster {Cut(clusterName)} ({reader}) (same Proxmox cluster)")
                : Tr($"Documented via {reader} (same Proxmox server)"));
        }
        return raw;
    }

    /// <returns><c>true</c> if the resource list was read and there is at least one node.</returns>
    private static async Task<bool> ReadAllAsync(CollectContext ctx, Api api, JsonObject raw, List<JsonNode> nodeEntries)
    {
        List<JsonNode>? resources = null;
        await ctx.SectionAsync(Tr("Read resources"), async () => resources = Items(await api.GetAsync("cluster/resources").ConfigureAwait(false)).ToList())
            .ConfigureAwait(false);
        var complete = resources is not null && nodeEntries.Count > 0;
        resources ??= [];

        var nodes = new JsonArray();
        raw["nodes"] = nodes;
        var onlineNodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Single node without cluster: the status list contains only it.
        foreach (var entry in nodeEntries)
        {
            var name = Str(entry, "name")!;
            var resource = resources.FirstOrDefault(r => Str(r, "type") == "node" && Str(r, "node") == name);
            var online = Bool(entry, "online") ?? Str(resource, "status") == "online";
            var node = new JsonObject
            {
                ["name"] = name,
                ["ip"] = Str(entry, "ip"),
                ["online"] = online,
                ["maxcpu"] = Num(resource, "maxcpu"),
                ["memoryBytes"] = Num(resource, "maxmem"),
                ["uptimeSeconds"] = Num(resource, "uptime"),
            };
            nodes.Add(node);
            // A failed node does not answer (the API forwards and runs into an error): do not ask it, not about its guests
            // either (see below).
            if (!online) continue;
            onlineNodes.Add(name);
            await ctx.SectionAsync(Tr($"Read node {name}"), async () =>
            {
                var s = await api.GetAsync($"nodes/{name}/status").ConfigureAwait(false);
                node["pveVersion"] = Str(s, "pveversion");
                node["kernel"] = Str(s?["current-kernel"], "release") ?? Str(s, "kversion");
                node["cpuModel"] = Str(s?["cpuinfo"], "model");
                node["cpuSockets"] = Num(s?["cpuinfo"], "sockets");
                // Proxmox reports cores per socket; as for vSphere the total is stored (the document divides by the sockets).
                node["cpuCores"] = Num(s?["cpuinfo"], "cores") * (Num(s?["cpuinfo"], "sockets") ?? 1);
                node["cpuThreads"] = Num(s?["cpuinfo"], "cpus");
                node["memoryBytes"] = Num(s?["memory"], "total") ?? Num(resource, "maxmem");
                node["bootMode"] = Str(s?["boot-info"], "mode");
            }).ConfigureAwait(false);
            await ctx.SectionAsync(Tr($"Read subscription of {name}"), async () =>
            {
                var s = await api.GetAsync($"nodes/{name}/subscription").ConfigureAwait(false);
                node["subscription"] = new JsonObject
                {
                    // Proxmox writes "active", older versions also "Active".
                    ["status"] = Str(s, "status")?.ToLowerInvariant(),
                    ["level"] = Str(s, "level"),
                    ["product"] = Str(s, "productname"),
                    ["nextDueDate"] = Str(s, "nextduedate"),
                    // With Sys.Audit the full key is returned: truncated immediately, never stored in full.
                    ["keyEnd"] = Str(s, "key") is { } k ? CollectorText.MaskKey(k) : null,
                };
            }).ConfigureAwait(false);
            await ctx.SectionAsync(Tr($"Read network of {name}"), async () =>
            {
                var interfaces = AtMost(ctx, Items(await api.GetAsync($"nodes/{name}/network").ConfigureAwait(false)), MaxInterfacesPerNode,
                    Tr($"network interfaces on {name}"));
                node["network"] = new JsonArray(interfaces
                    .OrderBy(i => Str(i, "iface"), StringComparer.OrdinalIgnoreCase)
                    .Select(i => (JsonNode?)new JsonObject
                    {
                        ["iface"] = Str(i, "iface"),
                        ["type"] = Str(i, "type"),
                        ["active"] = Bool(i, "active"),
                        // Without a mask, only the address.
                        ["cidr"] = Str(i, "cidr") ?? Join(Str(i, "address"), Str(i, "netmask"), "/"),
                        ["gateway"] = Str(i, "gateway"),
                        ["cidr6"] = Str(i, "cidr6"),
                        ["bridgePorts"] = Str(i, "bridge_ports"),
                        ["vlanAware"] = Bool(i, "bridge_vlan_aware"),
                        ["slaves"] = Str(i, "slaves"),
                        ["bondMode"] = Str(i, "bond_mode"),
                        ["vlanId"] = Num(i, "vlan-id"),
                        ["vlanRawDevice"] = Str(i, "vlan-raw-device"),
                        ["mtu"] = Num(i, "mtu"),
                        ["comment"] = Str(i, "comments")?.Trim(),
                    }).ToArray());
            }).ConfigureAwait(false);
        }

        raw["storages"] = new JsonArray(AtMost(ctx, resources.Where(r => Str(r, "type") == "storage"), MaxStorages, Tr("storage entries"))
            .OrderBy(r => Str(r, "storage"), StringComparer.OrdinalIgnoreCase).ThenBy(r => Str(r, "node"), StringComparer.OrdinalIgnoreCase)
            .Select(r => (JsonNode?)new JsonObject
            {
                ["name"] = Str(r, "storage"),
                ["node"] = Str(r, "node"),
                ["type"] = Str(r, "plugintype"),
                ["content"] = Str(r, "content"),
                ["shared"] = Bool(r, "shared"),
                ["status"] = Str(r, "status"),
                ["capacityBytes"] = Num(r, "maxdisk"),
                ["usedBytes"] = Num(r, "disk"),
            }).ToArray());

        var guests = AtMost(ctx, resources.Where(r => Str(r, "type") is "qemu" or "lxc" && Num(r, "vmid") is not null && NodeName(Str(r, "node")) is not null)
            .OrderBy(r => Num(r, "vmid")), MaxGuests, Tr("VMs and containers")).ToList();
        var list = new JsonArray();
        raw["guests"] = list;
        if (guests.Count > MaxGuestDetails)
        {
            raw["truncated"] = true;
            Warn(ctx, Tr($"More than {MaxGuestDetails} VMs and containers: configuration and snapshots read only for the first "
                         + $"{MaxGuestDetails}"));
        }
        var index = 0;
        foreach (var r in guests)
        {
            var guest = MapGuest(r);
            list.Add(guest);
            if (index++ >= MaxGuestDetails) continue;
            // Guests of a failed node: only the overview (the request would run into an error there); the document lists the
            // node as offline.
            if (!onlineNodes.Contains(Str(r, "node")!)) continue;
            var kind = Str(r, "type")!;
            var vmid = Num(r, "vmid");
            var path = $"nodes/{Str(r, "node")}/{kind}/{vmid}";
            await ctx.SectionAsync(Tr($"Read {(kind == "qemu" ? "VM" : "Container")} {vmid}"), async () =>
            {
                MapConfig(guest, kind, await api.GetAsync(path + "/config").ConfigureAwait(false));
                // "current" is the running state, not a snapshot.
                var snapshots = AtMost(ctx, Items(await api.GetAsync(path + "/snapshot").ConfigureAwait(false))
                    .Where(s => Str(s, "name") is { } n && n != "current"), MaxSnapshotsPerGuest, Tr($"snapshots of {vmid}"));
                guest["snapshots"] = new JsonArray(snapshots.Select(s => (JsonNode?)new JsonObject
                {
                    ["name"] = Str(s, "name"),
                    ["description"] = Str(s, "description")?.Trim(),
                    // Upper limit: year 9999, above that FromUnixTimeSeconds throws.
                    ["created"] = Num(s, "snaptime") is { } t and > 0 and < 253402300800
                        ? DateTimeOffset.FromUnixTimeSeconds(t).ToString("o", CultureInfo.InvariantCulture) : null,
                    ["withMemory"] = Bool(s, "vmstate"),
                    ["parent"] = Str(s, "parent"),
                }).ToArray());
            }).ConfigureAwait(false);
        }

        await ctx.SectionAsync(Tr("Read backup jobs"), async () =>
        {
            var jobs = AtMost(ctx, Items(await api.GetAsync("cluster/backup").ConfigureAwait(false)), MaxJobs, Tr("Backup jobs"));
            raw["backupJobs"] = new JsonArray(jobs.Select(b => (JsonNode?)new JsonObject
            {
                ["id"] = Str(b, "id"),
                // If "enabled" is missing, the job is active (Proxmox default).
                ["enabled"] = Bool(b, "enabled") ?? true,
                ["schedule"] = Str(b, "schedule") ?? Join(Str(b, "dow"), Str(b, "starttime"), " "),
                ["storage"] = Str(b, "storage"),
                ["node"] = Str(b, "node"),
                ["all"] = Bool(b, "all"),
                ["vmid"] = Str(b, "vmid"),
                ["exclude"] = Str(b, "exclude"),
                ["pool"] = Str(b, "pool"),
                ["mode"] = Str(b, "mode"),
                ["retention"] = PruneText(b["prune-backups"]),
                ["comment"] = Str(b, "comment")?.Trim(),
            }).ToArray());
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read replication"), async () =>
        {
            var jobs = AtMost(ctx, Items(await api.GetAsync("cluster/replication").ConfigureAwait(false)), MaxJobs, Tr("replication jobs"));
            raw["replication"] = new JsonArray(jobs.Select(j => (JsonNode?)new JsonObject
            {
                ["id"] = Str(j, "id"),
                ["guest"] = Num(j, "guest"),
                ["target"] = Str(j, "target"),
                ["schedule"] = Str(j, "schedule"),
                ["disabled"] = Bool(j, "disable") ?? false,
                ["comment"] = Str(j, "comment")?.Trim(),
            }).ToArray());
        }).ConfigureAwait(false);

        // Ceph only if a Ceph storage is configured. No hint on error: an RBD storage can point to an external Ceph cluster,
        // then Proxmox itself has no Ceph status (the API reports an error).
        if (resources.Any(r => Str(r, "type") == "storage" && Str(r, "plugintype") is "rbd" or "cephfs"))
        {
            ctx.Step(Tr("Read Ceph state"));
            try
            {
                var ceph = await api.GetAsync("cluster/ceph/status").ConfigureAwait(false);
                raw["ceph"] = new JsonObject { ["health"] = Str(ceph?["health"], "status") };
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                raw["ceph"] = null;
            }
        }
        return complete;
    }

    /// <summary>At most <paramref name="max"/> entries; beyond that a hint (the job then counts as incomplete).</summary>
    private static List<JsonNode> AtMost(CollectContext ctx, IEnumerable<JsonNode> items, int max, string what)
    {
        var list = items.Take(max + 1).ToList();
        if (list.Count <= max) return list;
        Warn(ctx, Tr($"More than {max} {what}: only the first {max} included"));
        list.RemoveAt(max);
        return list;
    }

    private static string Cut(string text) => TextLimit.Shorten(text, MaxNameInText);

    private static JsonObject MapGuest(JsonNode r) => new()
    {
        ["vmid"] = Num(r, "vmid"),
        ["kind"] = Str(r, "type"),
        ["name"] = Str(r, "name"),
        ["node"] = Str(r, "node"),
        ["status"] = Str(r, "status"),
        ["template"] = Bool(r, "template") ?? false,
        ["vcpu"] = Num(r, "maxcpu"),
        ["memoryBytes"] = Num(r, "maxmem"),
        ["diskBytes"] = Num(r, "maxdisk"),
        ["haState"] = Str(r, "hastate"),
        ["tags"] = Str(r, "tags"),
        ["lock"] = Str(r, "lock"),
        ["snapshots"] = new JsonArray(),
    };

    // Disks: QEMU scsi/virtio/sata/ide/efidisk/tpmstate, LXC rootfs/mp; network: net0 …; Cloud-Init IP: ipconfig0 ….
    [GeneratedRegex(@"^(scsi|virtio|sata|ide|efidisk|tpmstate|mp)\d{1,3}$|^rootfs$")]
    private static partial Regex DiskKey();

    [GeneratedRegex(@"^net\d{1,3}$")]
    private static partial Regex NicKey();

    [GeneratedRegex(@"^ipconfig\d{1,3}$")]
    private static partial Regex IpConfigKey();

    [GeneratedRegex(@"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")]
    private static partial Regex Mac();

    private static readonly HashSet<string> NicModels = new(StringComparer.OrdinalIgnoreCase)
    {
        "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "i82551", "i82557b", "i82559er", "ne2k_isa", "ne2k_pci", "pcnet",
        "e1000-82540em", "e1000-82544gc", "e1000-82545em",
    };

    /// <summary>Named fields only; never keys with secrets or raw parameters (cipassword, sshkeys, args, hookscript, env,
    /// lxc).</summary>
    internal static void MapConfig(JsonObject guest, string kind, JsonNode? config)
    {
        if (config is not JsonObject c) return;
        guest["name"] ??= Str(c, kind == "lxc" ? "hostname" : "name");
        guest["cores"] = Num(c, "cores");
        guest["sockets"] = Num(c, "sockets");
        // From PVE 8 also as the property list "current=4096".
        guest["memoryMb"] = Num(c, "memory") ?? (Str(c, "memory") is { } mem && long.TryParse(Props(mem).GetValueOrDefault("current"), NumberStyles.None, CultureInfo.InvariantCulture, out var mb) ? mb : null);
        guest["osType"] = Str(c, "ostype");
        guest["onBoot"] = Bool(c, "onboot");
        guest["description"] = Str(c, "description")?.Trim();
        if (kind == "qemu")
            // "agent" is "1", "0" or a property list "enabled=1,fstrim_cloned_disks=1".
            guest["agent"] = Str(c, "agent") is { } a && Props(a) is var ap ? IsTrue(ap.TryGetValue("enabled", out var en) ? en : ap.GetValueOrDefault("")) : null;
        if (kind == "lxc") guest["unprivileged"] = Bool(c, "unprivileged");

        var disks = new JsonArray();
        var nics = new JsonArray();
        var ips = new JsonArray();
        foreach (var (k, v) in c.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var text = Str(c, k);
            if (text is null) continue;
            if (DiskKey().IsMatch(k))
            {
                var p = Props(text);
                var volume = p.GetValueOrDefault("") ?? p.GetValueOrDefault("file") ?? p.GetValueOrDefault("volume");
                disks.Add(new JsonObject
                {
                    ["key"] = k,
                    ["storage"] = volume is null ? null : volume.Contains(':') ? volume[..volume.IndexOf(':')] : volume,
                    ["size"] = p.GetValueOrDefault("size"),
                    ["media"] = p.GetValueOrDefault("media"),
                    ["mountPoint"] = p.GetValueOrDefault("mp"),
                });
            }
            else if (NicKey().IsMatch(k))
            {
                var p = Props(text);
                // QEMU: "virtio=AA:BB:…" (model as key, MAC as value) or the long form "model=virtio,macaddr=…"; LXC:
                // name=eth0,hwaddr=…,ip=….
                var model = p.Keys.FirstOrDefault(NicModels.Contains);
                var modelName = model ?? p.GetValueOrDefault("model") ?? p.GetValueOrDefault("type");
                var ip = p.GetValueOrDefault("ip");
                nics.Add(new JsonObject
                {
                    ["key"] = k,
                    ["model"] = modelName,
                    ["name"] = p.GetValueOrDefault("name"),
                    ["mac"] = (model is not null ? p[model] : p.GetValueOrDefault("hwaddr") ?? p.GetValueOrDefault("macaddr")) is { } m && Mac().IsMatch(m) ? m : null,
                    ["bridge"] = p.GetValueOrDefault("bridge"),
                    ["vlan"] = p.GetValueOrDefault("tag"),
                    ["trunks"] = p.GetValueOrDefault("trunks"),
                    ["firewall"] = p.GetValueOrDefault("firewall") is { } f ? IsTrue(f) : null,
                    ["linkDown"] = IsTrue(p.GetValueOrDefault("link_down")) == true ? true : null,
                    ["ip"] = ip,
                });
                AddIp(ips, ip);
            }
            else if (kind == "qemu" && IpConfigKey().IsMatch(k))
            {
                AddIp(ips, Props(text).GetValueOrDefault("ip"));
            }
        }
        guest["disks"] = disks;
        guest["nics"] = nics;
        guest["ips"] = ips;
    }

    private static void AddIp(JsonArray ips, string? value)
    {
        // Only fixed addresses ("10.0.0.5/24"), not "dhcp" or "manual".
        if (value is null) return;
        var address = value.Split('/')[0];
        if (System.Net.IPAddress.TryParse(address, out _) && !ips.Any(i => i?.GetValue<string>() == address)) ips.Add(address);
    }

    /// <summary>Proxmox property list "a=1,b=2"; the first entry without a name is under "".</summary>
    internal static Dictionary<string, string?> Props(string text)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(64))
        {
            var i = part.IndexOf('=', StringComparison.Ordinal);
            if (i < 0) result.TryAdd("", part);
            else result.TryAdd(part[..i], part[(i + 1)..]);
        }
        return result;
    }

    private static string? PruneText(JsonNode? prune)
    {
        var p = prune is JsonObject o ? o.ToDictionary(x => x.Key, x => Str(o, x.Key)) : Str(prune) is { } s ? Props(s) : null;
        if (p is null) return null;
        var labels = new (string Key, string Label)[]
        {
            ("keep-all", Tr("all")), ("keep-last", Tr("last")), ("keep-hourly", Tr("hourly")), ("keep-daily", Tr("daily")),
            ("keep-weekly", Tr("weekly")), ("keep-monthly", Tr("monthly")), ("keep-yearly", Tr("yearly")),
        };
        var parts = labels.Where(l => p.TryGetValue(l.Key, out var v) && v is not null and not "0")
            .Select(l => l.Key == "keep-all" ? Tr("keep all") : $"{l.Label} {p[l.Key]}").ToList();
        return parts.Count == 0 ? null : string.Join(", ", parts);
    }

    /// <summary>Node names go into paths: only what Proxmox permits as a node name (no "/", no "..").</summary>
    internal static string? NodeName(string? name) => name is not null && NodeNamePattern().IsMatch(name) ? name : null;

    // \A … \z instead of ^ … $: $ would allow a \n at the end, and that would go into the path.
    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\z")]
    private static partial Regex NodeNamePattern();

    private static void Warn(CollectContext ctx, string message)
    {
        lock (ctx.Output)
        {
            if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
            ctx.Output.Status = CollectStatus.Partial;
        }
    }

    // ---------- JSON helpers (Proxmox returns booleans as 0/1, from configurations also as text) ----------

    private static IEnumerable<JsonNode> Items(JsonNode? data) => data is JsonArray a ? a.OfType<JsonNode>() : [];

    /// <summary>Text of a value, truncated (<see cref="CollectorText.Shorten"/>): this way no field can blow up the
    /// document.</summary>
    private static string? Str(JsonNode? node) => node is JsonValue v
        ? v.TryGetValue<string>(out var s) ? CollectorText.Shorten(s) : v.TryGetValue<long>(out var n) ? n.ToString(CultureInfo.InvariantCulture) : v.TryGetValue<double>(out var d) ? d.ToString(CultureInfo.InvariantCulture) : null
        : null;

    private static string? Str(JsonNode? node, string name) => node is JsonObject o && o.TryGetPropertyValue(name, out var v) ? Str(v) : null;

    private static long? Num(JsonNode? node, string name) =>
        Str(node, name) is { } s && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && d is >= long.MinValue and <= long.MaxValue
            ? (long)d : null;

    private static bool? Bool(JsonNode? node, string name) =>
        node is JsonObject o && o.TryGetPropertyValue(name, out var v) && v is JsonValue jv && jv.TryGetValue<bool>(out var b) ? b
        : IsTrue(Str(node, name));

    /// <summary>Proxmox booleans in configurations: 1/0, also yes/no, on/off, true/false.</summary>
    private static bool? IsTrue(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "1" or "yes" or "on" or "true" => true,
        "0" or "no" or "off" or "false" => false,
        _ => null,
    };

    private static string? Join(string? a, string? b, string sep) => a is null ? null : b is null ? a : a + sep + b;

    /// <summary>GET relative to the API base; returns "data" of the response.</summary>
    private sealed class Api(SafeHttp http, Uri baseUri, CancellationToken ct)
    {
        public async Task<JsonNode?> GetAsync(string path)
        {
            System.Text.Json.JsonDocument doc;
            try
            {
                doc = await http.GetJsonAsync(new Uri(baseUri, path), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (SafeHttp.StatusOf(ex) == 403)
            {
                throw new IOException(Tr("HTTP 403, no permission (role PVEAuditor on \"/\", with privilege separation also on the "
                                         + "token)"), ex);
            }
            using var _ = doc;
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object && doc.RootElement.TryGetProperty("data", out var data)
                ? JsonNode.Parse(data.GetRawText())
                : null;
        }
    }
}
