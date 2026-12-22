using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Transports.Vim;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// Reads vCenter or a single ESXi via the vSphere web service (read-only methods only, see <see cref="SafeVim"/>). Result under
/// "vsphere": service, data centers, clusters, hosts with network, datastores, networks, VMs, licenses.
/// </summary>
internal static class VsphereReader
{
    /// <summary>Key under which a vCenter stores the names and addresses of its hosts for the ESXi jobs.</summary>
    internal const string ManagedHostsKey = "vsphere.managedHosts";

    internal const int MaxTextLength = CollectorText.MaxTextLength;
    private const int MaxSnapshotDepth = 32;

    private static readonly XNamespace V = "urn:vim25";

    private static readonly Dictionary<string, string[]> Inventory = new()
    {
        ["Datacenter"] = ["name"],
        ["ComputeResource"] = ["name", "host"],
        ["HostSystem"] =
        [
            "name", "parent", "overallStatus", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "runtime.bootTime",
            "summary.hardware", "summary.config.product", "hardware.systemInfo",
            "config.network.vswitch", "config.network.portgroup", "config.network.pnic", "config.network.vnic",
        ],
        ["Datastore"] =
        [
            "name", "overallStatus", "summary.type", "summary.capacity", "summary.freeSpace", "summary.uncommitted", "summary.accessible",
            "summary.multipleHostAccess", "host",
        ],
        ["Network"] = ["name"],
        ["VirtualMachine"] =
        [
            "name", "runtime.powerState", "runtime.connectionState", "runtime.host", "config.template", "config.guestFullName", "config.version",
            "config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.device", "config.annotation", "config.uuid", "config.instanceUuid",
            "guest.toolsStatus", "guest.toolsVersionStatus2", "guest.toolsRunningStatus", "guest.toolsVersion", "guest.hostName", "guest.ipAddress",
            "guest.guestFullName", "guest.net", "summary.storage.committed", "summary.storage.uncommitted", "snapshot",
        ],
    };

    // Separate from the inventory: a property list also applies to subtypes (clusters are ComputeResources, distributed port
    // groups are Networks); in one query the lists overlapped.
    private static readonly Dictionary<string, string[]> Details = new()
    {
        ["ClusterComputeResource"] =
        [
            "overallStatus", "summary.numHosts", "summary.numEffectiveHosts",
            "configuration.dasConfig.enabled", "configuration.drsConfig.enabled", "configuration.drsConfig.defaultVmBehavior",
        ],
        ["DistributedVirtualPortgroup"] = ["config.defaultPortConfig", "config.distributedVirtualSwitch"],
    };

    /// <summary>Reads the target and attaches the result under "vsphere" right away (kept on timeout).</summary>
    /// <param name="expectedApiType">VirtualCenter or HostAgent: if the address reports something else, no logon.</param>
    /// <param name="deviceAccounts">ESXi direct: rejection applies to this device only (see <see cref="SafeVim"/>).</param>
    /// <param name="port">For tests only (test server); vSphere always answers on 443.</param>
    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile credential, string expectedApiType, bool deviceAccounts,
        CancellationToken ct, int port = 443)
    {
        // The address from discovery, not the reverse name (as with Redfish: an outdated DNS entry would otherwise send the
        // password to a different computer).
        using var vim = new SafeVim(ctx.Transport, ctx.Target.Address, credential, deviceAccounts, port);
        ctx.Step(Tr("Query vSphere service"));
        var about = await vim.ConnectAsync(ct).ConfigureAwait(false);
        var apiType = Text(about, "apiType");
        if (!string.Equals(apiType, expectedApiType, StringComparison.Ordinal))
            throw new IOException(Tr($"{ctx.Target.DisplayName}: identifies itself as {apiType ?? "?"} instead of {expectedApiType}; "
                                     + $"no logon"));

        ctx.Step(Tr("Log on"));
        try
        {
            await vim.LoginAsync(ctx.CredentialVerified, ct).ConfigureAwait(false);
        }
        catch (IOException) when (!ct.IsCancellationRequested)
        {
            // Accepted, but without a session cookie: log off the session anyway (no effect without a cookie, does no harm).
            await vim.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        // Deliberately no MarkAuthenticated: the certificate is unchecked on first contact, a foreign service could "accept"
        // any password. The profile block is released, however, so that all hosts with the same profile do not wait one after
        // another.
        ctx.MarkLoginAccepted();
        var raw = new JsonObject { ["about"] = About(about) };
        ctx.Output.Data["vsphere"] = raw;
        try
        {
            await ReadInventoryAsync(ctx, vim, raw, ct).ConfigureAwait(false);
            if (vim.LicenseManager is { } lm)
                await ctx.SectionAsync(Tr("Read licenses"), async () =>
                {
                    var obj = await vim.RetrieveObjectAsync(lm, ["licenses"], ct).ConfigureAwait(false);
                    raw["licenses"] = new JsonArray(Items(Prop(obj, "licenses")).Select(l => (JsonNode?)MapLicense(l)).ToArray());
                }).ConfigureAwait(false);
            if (vim.Truncated)
            {
                raw["truncated"] = true;
                Warn(ctx, Tr($"Environment too large (more than {SafeVim.MaxObjects} objects, {SafeVim.MaxPages} pages or "
                             + $"{SafeVim.MaxBytesPerQuery / 1024 / 1024} MB): only part was read"));
            }
        }
        finally
        {
            ctx.Step(Tr("Log off"));
            await vim.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
        }
        return raw;
    }

    private static async Task ReadInventoryAsync(CollectContext ctx, SafeVim vim, JsonObject raw, CancellationToken ct)
    {
        ctx.Step(Tr("Read inventory"));
        // A faulty service can deliver objects twice: each only once.
        var objects = (await vim.RetrieveInventoryAsync(Inventory, ct).ConfigureAwait(false)).DistinctBy(o => o.Ref).ToList();
        // Duplicate or unreadable references from a faulty service must not abort reading: the first one wins.
        var byRef = new Dictionary<string, VimObject>(StringComparer.Ordinal);
        foreach (var o in objects) byRef.TryAdd(o.Ref.Value, o);
        string? NameOf(VimRef? r) => r is not null && byRef.TryGetValue(r.Value, out var o) ? Text(Prop(o, "name")) : null;

        Dictionary<string, VimObject> details = new(StringComparer.Ordinal);
        await ctx.SectionAsync(Tr("Read cluster and distributed port groups"), async () =>
        {
            foreach (var d in await vim.RetrieveInventoryAsync(Details, ct).ConfigureAwait(false)) details[d.Ref.Value] = d;
        }).ConfigureAwait(false);

        raw["datacenters"] = Array(objects.Where(o => o.Ref.Type == "Datacenter").Select(o => new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
        }));

        raw["clusters"] = Array(objects.Where(o => o.Ref.Type == "ClusterComputeResource").Select(o =>
        {
            details.TryGetValue(o.Ref.Value, out var d);
            return new JsonObject
            {
                ["id"] = o.Ref.Value,
                ["name"] = Text(Prop(o, "name")),
                ["hosts"] = Array(Refs(Prop(o, "host")).Select(h => (JsonNode?)NameOf(h))),
                ["ha"] = Bool(Prop(d, "configuration.dasConfig.enabled")),
                ["drs"] = Bool(Prop(d, "configuration.drsConfig.enabled")),
                ["drsBehavior"] = Text(Prop(d, "configuration.drsConfig.defaultVmBehavior")),
                ["numHosts"] = Num(Prop(d, "summary.numHosts")),
                ["numEffectiveHosts"] = Num(Prop(d, "summary.numEffectiveHosts")),
                ["overallStatus"] = Text(Prop(d, "overallStatus")),
            };
        }));

        var hosts = objects.Where(o => o.Ref.Type == "HostSystem").ToList();
        raw["hosts"] = Array(hosts.Select(h => MapHost(h, byRef)));
        // For the ESXi jobs: these hosts are already documented and need no logon of their own. Only a vCenter reports this;
        // an ESXi read directly manages no other hosts. The vCenter does not have disconnected or unresponsive hosts up to
        // date: those are read directly.
        var isVcenter = raw["about"]?["apiType"]?.GetValue<string>() == "VirtualCenter";
        foreach (var h in isVcenter ? hosts.Where(h => Text(Prop(h, "runtime.connectionState")) == "connected") : [])
        {
            if (Text(Prop(h, "name")) is { Length: > 0 } name) ctx.Publish(ManagedHostsKey, name);
            foreach (var ip in Items(Prop(h, "config.network.vnic")).Select(v => Text(v, "spec", "ip", "ipAddress")).OfType<string>())
                ctx.Publish(ManagedHostsKey, ip);
        }

        raw["datastores"] = Array(objects.Where(o => o.Ref.Type == "Datastore").Select(o => new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
            ["type"] = Text(Prop(o, "summary.type")),
            ["capacityBytes"] = Num(Prop(o, "summary.capacity")),
            ["freeBytes"] = Num(Prop(o, "summary.freeSpace")),
            ["uncommittedBytes"] = Num(Prop(o, "summary.uncommitted")),
            ["accessible"] = Bool(Prop(o, "summary.accessible")),
            ["multipleHostAccess"] = Bool(Prop(o, "summary.multipleHostAccess")),
            ["overallStatus"] = Text(Prop(o, "overallStatus")),
            ["hosts"] = Array(Items(Prop(o, "host")).Select(m => (JsonNode?)NameOf(VimRefOf(m.Element(V + "key"))))),
        }));

        raw["networks"] = Array(objects.Where(o => o.Ref.Type is "Network" or "DistributedVirtualPortgroup" or "OpaqueNetwork").Select(o =>
        {
            details.TryGetValue(o.Ref.Value, out var d);
            var vlan = Prop(d, "config.defaultPortConfig")?.Element(V + "vlan");
            return new JsonObject
            {
                ["id"] = o.Ref.Value,
                ["name"] = Text(Prop(o, "name")),
                ["type"] = o.Ref.Type switch { "DistributedVirtualPortgroup" => Tr("distributed"), "OpaqueNetwork" => "NSX", _ => "Standard" },
                ["vlan"] = VlanText(vlan),
            };
        }));

        // Once per query, not per VM (otherwise quadratic with a few thousand VMs).
        var networkNames = objects.Where(v => v.Ref.Type is "Network" or "DistributedVirtualPortgroup" or "OpaqueNetwork")
            .DistinctBy(v => v.Ref.Value).ToDictionary(v => v.Ref.Value, v => Text(Prop(v, "name")), StringComparer.Ordinal);
        raw["vms"] = Array(objects.Where(o => o.Ref.Type == "VirtualMachine").Select(o => MapVm(o, byRef, networkNames)));
    }

    private static JsonObject MapHost(VimObject h, Dictionary<string, VimObject> byRef)
    {
        var hw = Prop(h, "summary.hardware");
        var product = Prop(h, "summary.config.product");
        var system = Prop(h, "hardware.systemInfo");
        var parent = RefOf(Prop(h, "parent"));
        var cluster = parent is { Type: "ClusterComputeResource" } && byRef.TryGetValue(parent.Value, out var c) ? Text(Prop(c, "name")) : null;
        var identifiers = Items(hw?.Element(V + "otherIdentifyingInfo")).Concat(Items(system?.Element(V + "otherIdentifyingInfo")))
            .Select(i => (Type: Text(i, "identifierType", "key"), Value: Text(i, "identifierValue"))).ToList();
        string? Identifier(string type) => identifiers.FirstOrDefault(i => i.Type == type && !string.IsNullOrWhiteSpace(i.Value)).Value?.Trim();

        var portgroups = Items(Prop(h, "config.network.portgroup")).ToList();
        return new JsonObject
        {
            ["id"] = h.Ref.Value,
            ["name"] = Text(Prop(h, "name")),
            ["cluster"] = cluster,
            ["vendor"] = Text(hw, "vendor"),
            ["model"] = Text(hw, "model"),
            // From 6.7 the serial number is given directly; older hosts name it (and the service tag) only in the identifiers.
            ["serialNumber"] = Text(system, "serialNumber") is { Length: > 0 } sn ? sn.Trim() : Identifier("SerialNumberTag"),
            ["serviceTag"] = Identifier("ServiceTag"),
            ["cpuModel"] = Text(hw, "cpuModel"),
            ["cpuSockets"] = Num(hw, "numCpuPkgs"),
            ["cpuCores"] = Num(hw, "numCpuCores"),
            ["cpuThreads"] = Num(hw, "numCpuThreads"),
            ["cpuMhz"] = Num(hw, "cpuMhz"),
            ["memoryBytes"] = Num(hw, "memorySize"),
            ["product"] = Text(product, "fullName"),
            ["version"] = Text(product, "version"),
            ["build"] = Text(product, "build"),
            ["connectionState"] = Text(Prop(h, "runtime.connectionState")),
            ["powerState"] = Text(Prop(h, "runtime.powerState")),
            ["maintenance"] = Bool(Prop(h, "runtime.inMaintenanceMode")),
            ["bootTime"] = Text(Prop(h, "runtime.bootTime")),
            ["overallStatus"] = Text(Prop(h, "overallStatus")),
            ["vswitches"] = Array(Items(Prop(h, "config.network.vswitch")).Select(s => new JsonObject
            {
                ["name"] = Text(s, "name"),
                ["mtu"] = Num(s, "mtu"),
                ["uplinks"] = Array(s.Elements(V + "pnic").Select(p => (JsonNode?)PnicName(p.Value))),
                ["portgroups"] = Array(portgroups.Where(pg => Text(pg, "spec", "vswitchName") == Text(s, "name")).Select(pg => (JsonNode?)Text(pg, "spec", "name"))),
            })),
            ["portgroups"] = Array(portgroups.Select(pg => new JsonObject
            {
                ["name"] = Text(pg, "spec", "name"),
                ["vlan"] = Num(pg, "spec", "vlanId"),
                ["vswitch"] = Text(pg, "spec", "vswitchName"),
            })),
            ["pnics"] = Array(Items(Prop(h, "config.network.pnic")).Select(p => new JsonObject
            {
                ["device"] = Text(p, "device"),
                ["mac"] = Text(p, "mac"),
                ["driver"] = Text(p, "driver"),
                ["speedMb"] = Num(p, "linkSpeed", "speedMb"),
            })),
            ["vmkernel"] = Array(Items(Prop(h, "config.network.vnic")).Select(v => new JsonObject
            {
                ["device"] = Text(v, "device"),
                ["portgroup"] = Text(v, "portgroup"),
                ["ip"] = Text(v, "spec", "ip", "ipAddress"),
                ["mask"] = Text(v, "spec", "ip", "subnetMask"),
                ["dhcp"] = Bool(v.Element(V + "spec")?.Element(V + "ip")?.Element(V + "dhcp")),
                ["mac"] = Text(v, "spec", "mac"),
                ["mtu"] = Num(v, "spec", "mtu"),
            })),
        };
    }

    private static JsonObject MapVm(VimObject o, Dictionary<string, VimObject> byRef, Dictionary<string, string?> networkNames)
    {
        var host = RefOf(Prop(o, "runtime.host"));
        var devices = Items(Prop(o, "config.hardware.device")).ToList();
        var snapshots = new JsonArray();
        foreach (var tree in Prop(o, "snapshot")?.Elements(V + "rootSnapshotList") ?? []) AddSnapshots(snapshots, tree, 0);
        var guestNet = Items(Prop(o, "guest.net")).ToList();
        return new JsonObject
        {
            ["id"] = o.Ref.Value,
            ["name"] = Text(Prop(o, "name")),
            ["powerState"] = Text(Prop(o, "runtime.powerState")),
            ["connectionState"] = Text(Prop(o, "runtime.connectionState")),
            ["template"] = Bool(Prop(o, "config.template")),
            ["host"] = host is not null && byRef.TryGetValue(host.Value, out var h) ? Text(Prop(h, "name")) : null,
            ["guestOs"] = Text(Prop(o, "config.guestFullName")),
            ["guestOsRunning"] = Text(Prop(o, "guest.guestFullName")),
            ["hwVersion"] = Text(Prop(o, "config.version")),
            ["vcpu"] = Num(Prop(o, "config.hardware.numCPU")),
            ["memoryMb"] = Num(Prop(o, "config.hardware.memoryMB")),
            ["committedBytes"] = Num(Prop(o, "summary.storage.committed")),
            ["uncommittedBytes"] = Num(Prop(o, "summary.storage.uncommitted")),
            ["guestHostName"] = Text(Prop(o, "guest.hostName")),
            ["ip"] = Text(Prop(o, "guest.ipAddress")),
            ["ips"] = Array(guestNet.SelectMany(n => n.Elements(V + "ipAddress")).Select(i => (JsonNode?)i.Value).Distinct()),
            ["toolsStatus"] = Text(Prop(o, "guest.toolsStatus")),
            ["toolsVersionStatus"] = Text(Prop(o, "guest.toolsVersionStatus2")),
            ["toolsRunning"] = Text(Prop(o, "guest.toolsRunningStatus")),
            ["toolsVersion"] = Text(Prop(o, "guest.toolsVersion")),
            ["uuid"] = Text(Prop(o, "config.uuid")),
            ["instanceUuid"] = Text(Prop(o, "config.instanceUuid")),
            // Free text (like Hyper-V notes): can contain passwords or names, see data sheet.
            ["annotation"] = Shorten(Text(Prop(o, "config.annotation"))),
            ["disks"] = Array(devices.Where(d => d.Element(V + "capacityInKB") is not null && d.Element(V + "backing")?.Element(V + "fileName") is not null)
                .Select(d => new JsonObject
                {
                    ["label"] = Text(d, "deviceInfo", "label"),
                    ["capacityBytes"] = Num(d, "capacityInBytes") ?? Num(d, "capacityInKB") * 1024,
                    ["file"] = Text(d, "backing", "fileName"),
                    ["thin"] = Bool(d.Element(V + "backing")?.Element(V + "thinProvisioned")),
                })),
            ["nics"] = Array(devices.Where(d => d.Element(V + "macAddress") is not null).Select(d => new JsonObject
            {
                ["label"] = Text(d, "deviceInfo", "label"),
                ["mac"] = Text(d, "macAddress"),
                ["type"] = TypeOf(d),
                ["network"] = Text(d, "backing", "deviceName")
                              ?? (Text(d, "backing", "port", "portgroupKey") is { } pg && networkNames.TryGetValue(pg, out var n) ? n : null),
                ["connected"] = Bool(d.Element(V + "connectable")?.Element(V + "connected")),
            })),
            ["snapshots"] = snapshots,
        };
    }

    private static void AddSnapshots(JsonArray list, XElement tree, int depth)
    {
        if (depth >= MaxSnapshotDepth) return;
        list.Add(new JsonObject
        {
            ["name"] = Shorten(Text(tree, "name")),
            ["description"] = Shorten(Text(tree, "description")),
            ["created"] = Text(tree, "createTime"),
            ["state"] = Text(tree, "state"),
            ["quiesced"] = Bool(tree.Element(V + "quiesced")),
        });
        foreach (var child in tree.Elements(V + "childSnapshotList")) AddSnapshots(list, child, depth + 1);
    }

    /// <summary>
    /// The license key is a secret (the license could be used elsewhere with it): only the last 5 characters, as usual in the
    /// vSphere interfaces, for matching against the licensing portal.
    /// </summary>
    internal static JsonObject MapLicense(XElement l)
    {
        var key = Text(l, "licenseKey") ?? "";
        var expiration = l.Elements(V + "properties").FirstOrDefault(p => Text(p, "key") == "expirationDate");
        return new JsonObject
        {
            ["name"] = Text(l, "name"),
            ["edition"] = Text(l, "editionKey"),
            ["total"] = Num(l, "total"),
            ["used"] = Num(l, "used"),
            ["costUnit"] = Text(l, "costUnit"),
            ["keyEnd"] = MaskKey(key),
            ["expiration"] = Text(expiration, "value"),
        };
    }

    internal static string? MaskKey(string key) => CollectorText.MaskKey(key);

    private static JsonObject About(XElement about) => new()
    {
        ["name"] = Text(about, "name"),
        ["fullName"] = Text(about, "fullName"),
        ["version"] = Text(about, "version"),
        ["build"] = Text(about, "build"),
        ["apiType"] = Text(about, "apiType"),
        ["apiVersion"] = Text(about, "apiVersion"),
        ["instanceUuid"] = Text(about, "instanceUuid"),
    };

    private static string? VlanText(XElement? vlan)
    {
        if (vlan is null) return null;
        if (Num(vlan, "vlanId") is { } id) return id == 0 ? Tr("no VLAN") : id.ToString(CultureInfo.InvariantCulture);
        var ranges = vlan.Elements(V + "vlanId").Select(r => $"{Text(r, "start")}-{Text(r, "end")}").ToList();
        return ranges.Count > 0 ? "Trunk " + string.Join(", ", ranges) : null;
    }

    // "key-vim.host.PhysicalNic-vmnic0" → "vmnic0"
    private static string PnicName(string key) => key.Contains('-') ? key[(key.LastIndexOf('-') + 1)..] : key;

    private static void Warn(CollectContext ctx, string message)
    {
        lock (ctx.Output)
        {
            if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
        }
    }

    // ---------- XML helpers ----------

    private static XElement? Prop(VimObject? o, string path) => o is not null && o.Properties.TryGetValue(path, out var v) ? v : null;

    private static IEnumerable<XElement> Items(XElement? val) => val?.Elements() ?? [];

    private static XElement? Child(XElement? e, params string[] path)
    {
        foreach (var p in path) e = e?.Element(V + p);
        return e;
    }

    private static string? Text(XElement? e, params string[] path) =>
        Child(e, path) is { } c && !c.HasElements ? c.Value : null;

    private static long? Num(XElement? e, params string[] path) =>
        long.TryParse(Text(e, path), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static bool? Bool(XElement? e) => e?.Value.Trim() switch { "true" => true, "false" => false, _ => null };

    private static VimRef? RefOf(XElement? e) => SafeVimRefs.Read(e);
    private static VimRef? VimRefOf(XElement? e) => SafeVimRefs.Read(e);

    private static IEnumerable<VimRef> Refs(XElement? val) => Items(val).Select(SafeVimRefs.Read).OfType<VimRef>();

    private static string? TypeOf(XElement e) =>
        e.Attribute(XName.Get("type", "http://www.w3.org/2001/XMLSchema-instance"))?.Value.Split(':')[^1];

    private static string? Shorten(string? text) => CollectorText.Shorten(text);

    private static JsonArray Array(IEnumerable<JsonNode?> items) => new(items.ToArray());
    private static JsonArray Array(IEnumerable<JsonObject> items) => new(items.Select(i => (JsonNode?)i).ToArray());
}

/// <summary>Reads an object reference (element with a type attribute) from a response.</summary>
internal static class SafeVimRefs
{
    public static VimRef? Read(XElement? e) =>
        e?.Attribute("type")?.Value is { } type && e.Value.Length > 0 ? new VimRef(type, e.Value) : null;
}
