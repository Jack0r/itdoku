using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Kind of a box; <see cref="Subnet"/> only in the logical view.</summary>
public enum MapNodeKind { Network, Server, Hypervisor, Storage, Ups, Unread, Subnet }

/// <summary>A device of the map. <see cref="Key"/> refers to its section in the document (see <see
/// cref="Section.Key"/>).</summary>
public sealed record MapNode(string Id, string Label, MapNodeKind Kind)
{
    public string? Detail { get; init; }
    public string? Key { get; init; }
    public bool StpRoot { get; init; }
    /// <summary>MAC addresses on access ports that belong to no known system (endpoints).</summary>
    public int Endpoints { get; init; }
}

/// <summary>Source of a connection; <see cref="Address"/>: router address in a subnet (logical view).</summary>
public enum MapLinkSource { Lldp, Cdp, MacTable, Address }

/// <summary>Connection between two devices. For MAC tables A is the switch on whose port B was learned.</summary>
public sealed record MapLink(string A, string? PortA, string B, string? PortB, MapLinkSource Source)
{
    /// <summary>Both sides report the connection (LLDP/CDP), or both MAC tables see each other.</summary>
    public bool BothSides { get; init; }
    /// <summary>STP: port does not forward (blocked).</summary>
    public bool Blocked { get; init; }
    public string? Lag { get; init; }
    public string? Note { get; init; }
    public bool Derived => Source == MapLinkSource.MacTable;
}

public sealed class NetworkGraph
{
    public List<MapNode> Nodes { get; } = [];
    public List<MapLink> Links { get; } = [];
    /// <summary>Known systems whose MAC address was seen on several possible ports (one line per system).</summary>
    public List<(string Device, string Text)> Ambiguous { get; } = [];

    public MapNode Node(string id) => Nodes.First(n => n.Id == id);
}

/// <summary>
/// Builds the network graph (physical view) from the raw data of a run. Pure function without network access. Devices count as
/// the same only via MAC addresses and serial numbers, never via names alone (factory names such as "switch" occur multiple
/// times). Connections from LLDP/CDP are reported ones, those from MAC tables derived ones.
/// </summary>
internal static class NetworkMap
{
    /// <summary>Unread neighbors: text of the vendor description in the box.</summary>
    private const int DetailLength = 40;

    /// <summary>Collectors with vSphere raw data (section "vsphere"), including the RVTools import.</summary>
    internal static bool IsVsphere(CollectorOutput o) => o.Collector is "vcenter" or "esxi" or "rvtools";

    /// <summary>
    /// Vendor prefixes of virtual adapters (Hyper-V, VMware, VirtualBox, Parallels, Xen, Cisco AnyConnect). Such MACs occur
    /// identically on different machines (MAC pools, VPN adapters) and therefore do not merge devices.
    /// </summary>
    private static readonly HashSet<string> VirtualOuis = new(StringComparer.Ordinal)
        { "00:15:5D", "00:50:56", "00:0C:29", "00:05:69", "08:00:27", "00:1C:42", "00:16:3E", "00:05:9A" };

    /// <summary>Hyper-V assigns VM MACs from this prefix; ITDoku does not read the VM MACs themselves there.</summary>
    private const string HyperVOui = "00:15:5D";

    /// <summary>Vendors' serial number placeholders (without spaces; those with spaces are dropped anyway).</summary>
    private static readonly HashSet<string> PlaceholderSerials = new(StringComparer.OrdinalIgnoreCase)
    {
        "123456789", "1234567890", "0123456789", "12345678", "Default", "Default_string", "Unknown", "None", "NotSpecified",
        "Not_Specified", "SystemSerialNumber", "ChassisSerialNumber", "To_be_filled_by_O.E.M.",
    };

    private sealed class Candidate(string id, string label, MapNodeKind kind, int rank)
    {
        public string Id { get; set; } = id;
        public string Label { get; } = label;
        public MapNodeKind Kind { get; } = kind;
        /// <summary>
        /// Who determines name, kind and section when merging: switch (SNMP with bridge data) before Windows/hypervisor before
        /// SNMP without bridge data (server with SNMP service) before BMC.
        /// </summary>
        public int Rank { get; } = rank;
        public string? Detail { get; init; }
        public string? Key { get; init; }
        public HashSet<string> Macs { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Ips { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Serials { get; } = new(StringComparer.OrdinalIgnoreCase);
        public JsonObject? Snmp { get; init; }
    }

    private sealed class Device
    {
        public required string Id { get; init; }
        public required List<Candidate> Parts { get; init; }
        public JsonObject? Snmp => Parts.Select(p => p.Snmp).FirstOrDefault(s => s is not null);
        public IEnumerable<string> Macs => Parts.SelectMany(p => p.Macs);
        public IEnumerable<string> Ips => Parts.SelectMany(p => p.Ips);
        public Candidate Main => Parts.OrderBy(p => p.Rank).ThenBy(p => p.Id, StringComparer.Ordinal).First();
    }

    public static NetworkGraph Build(IReadOnlyList<CollectorOutput> outputs)
    {
        var vmMacs = new HashSet<string>(StringComparer.Ordinal);
        var candidates = new List<Candidate>();
        // Devices that SNMP has read: their ports, MAC tables and neighbors come from there, not from the SSH CLI.
        var snmpRead = outputs.Where(o => o.Collector == "snmp" && o.Data["snmp"] is JsonObject).Select(o => o.Target).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var o in outputs.OrderBy(o => o.Collector, StringComparer.Ordinal).ThenBy(o => o.Target, StringComparer.Ordinal))
            AddCandidates(o, candidates, vmMacs, snmpRead);
        // Keep identifiers unique (two outputs with the same device, for example a cluster node read twice).
        var usedIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in candidates)
            for (var n = 2; !usedIds.Add(c.Id); n++)
                c.Id = $"{c.Id.Split('#')[0]}#{n}";

        var devices = Merge(candidates);
        var byId = devices.ToDictionary(d => d.Id, StringComparer.Ordinal);
        var macOwner = Owners(devices, d => d.Macs);
        var ipOwner = Owners(devices, d => d.Ips);
        // Systems with IP only (Proxmox nodes): MAC from the ARP tables of the routers and layer 3 switches.
        var ipOnly = devices.Where(d => !d.Macs.Any()).ToHashSet();
        foreach (var arp in devices.Where(d => d.Snmp is not null).SelectMany(d => Rows(d.Snmp, "arp")))
            if (Mac(Str(arp, "mac")) is { } mac && Str(arp, "ip") is { } ip && ipOwner.GetValueOrDefault(ip) is { } owner
                && ipOnly.Contains(owner) && !macOwner.ContainsKey(mac) && !vmMacs.Contains(mac))
            {
                macOwner[mac] = owner;
                owner.Main.Macs.Add(mac);
            }
        foreach (var mac in vmMacs) macOwner.Remove(mac);

        var graph = new NetworkGraph();
        var unread = new SortedDictionary<string, MapNode>(StringComparer.Ordinal);
        var links = new List<MapLink>();
        var snmpDevices = devices.Where(d => d.Snmp is not null).ToList();

        // ---------- LLDP/CDP ----------
        // Per switch and port: which devices the neighbor belongs to (for the MAC table: what is learned there may also only
        // be seen through this device).
        var portNeighbors = new Dictionary<(string Device, int IfIndex), HashSet<string>>();
        // Unread LLDP neighbors per port: if the same device also announces itself there via CDP (only with name), it does not
        // become a second box. Matching by name stays limited to the same port.
        var lldpUnread = new Dictionary<(string Device, int IfIndex), List<(string Name, string Id)>>();
        foreach (var s in snmpDevices)
        {
            var ports = Ports(s.Snmp!);
            foreach (var n in Rows(s.Snmp, "neighbors").OrderBy(n => Str(n, "protocol") == "CDP" ? 1 : 0))
            {
                var cdp = Str(n, "protocol") == "CDP";
                var (target, created) = Resolve(n, macOwner, ipOwner, unread);
                if (target is null || target == s.Id) continue;
                var ifIndex = (int?)Num(n, "ifIndex");
                if (target.StartsWith("nb:", StringComparison.Ordinal) && ifIndex is { } li && ShortName(Str(n, "name")) is { } shortName)
                {
                    if (!cdp)
                    {
                        if (!lldpUnread.TryGetValue((s.Id, li), out var list)) lldpUnread[(s.Id, li)] = list = [];
                        list.Add((shortName, target));
                    }
                    else if (lldpUnread.GetValueOrDefault((s.Id, li)) is { } list && list.FindIndex(e => e.Name == shortName) is >= 0 and var at)
                    {
                        target = list[at].Id;
                        created = null;
                    }
                }
                if (created is not null) unread[target] = created;
                if (ifIndex is { } i)
                {
                    if (!portNeighbors.TryGetValue((s.Id, i), out var set)) portNeighbors[(s.Id, i)] = set = new(StringComparer.Ordinal);
                    set.Add(target);
                }
                var port = ifIndex is { } k ? ports.GetValueOrDefault(k) : null;
                links.Add(new MapLink(s.Id, Str(n, "localPort"), target, Str(n, "port"), cdp ? MapLinkSource.Cdp : MapLinkSource.Lldp)
                {
                    Blocked = Str(port, "stp") is "blocking" or "broken",
                    Lag = Int(port, "lag") is { } lag && ports.GetValueOrDefault(lag) is { } agg ? Str(agg, "name") : null,
                });
            }
        }
        links = Deduplicate(links, byId);
        var confirmedPairs = links.Select(l => Pair(l.A, l.B)).ToHashSet();

        // ---------- MAC tables ----------
        var portMacs = new Dictionary<(string Device, int IfIndex), HashSet<string>>();
        foreach (var s in snmpDevices)
        {
            var ports = Ports(s.Snmp!);
            foreach (var e in Rows(s.Snmp, "macTable"))
                if (Mac(Str(e, "mac")) is { } mac && Int(e, "ifIndex") is { } idx)
                {
                    var key = (s.Id, Aggregate(ports, idx));
                    if (!portMacs.TryGetValue(key, out var set)) portMacs[key] = set = new(StringComparer.Ordinal);
                    set.Add(mac);
                }
        }
        // MAC → ports on which it is learned (instead of searching all ports for every MAC).
        var macPorts = new Dictionary<string, List<(string Device, int IfIndex)>>(StringComparer.Ordinal);
        foreach (var (key, set) in portMacs)
            foreach (var mac in set)
            {
                if (!macPorts.TryGetValue(mac, out var list)) macPorts[mac] = list = [];
                list.Add(key);
            }
        // Hyper-V hosts: ITDoku does not read their VM MACs; unknown MACs with the Hyper-V prefix count as VM, not as endpoint.
        if (devices.Any(d => d.Parts.Any(p => p.Id.StartsWith("win:", StringComparison.Ordinal) && p.Kind == MapNodeKind.Hypervisor)))
            foreach (var mac in macPorts.Keys)
                if (mac.StartsWith(HyperVOui, StringComparison.Ordinal) && !macOwner.ContainsKey(mac)) vmMacs.Add(mac);
        // Neighbors on LAG members apply to the aggregation on which the MAC table learns.
        foreach (var s in snmpDevices)
        {
            var ports = Ports(s.Snmp!);
            foreach (var ((dev, ifIndex), set) in portNeighbors.Where(kv => kv.Key.Device == s.Id).ToList())
                if (Aggregate(ports, ifIndex) is var agg && agg != ifIndex)
                {
                    if (!portNeighbors.TryGetValue((dev, agg), out var aggSet)) portNeighbors[(dev, agg)] = aggSet = new(StringComparer.Ordinal);
                    aggSet.UnionWith(set);
                }
        }
        var threshold = snmpDevices.ToDictionary(d => d.Id, d => (int?)Num(d.Snmp, "uplinkMacs") ?? NetworkMapSettings.DefaultUplinkMacs);
        var nonVm = portMacs.ToDictionary(kv => kv.Key, kv => kv.Value.Count(m => !vmMacs.Contains(m)));
        // Read switches (with MAC table) and their own MACs.
        var bridgeIds = portMacs.Keys.Select(k => k.Device).ToHashSet(StringComparer.Ordinal);
        var bridgeMacs = snmpDevices.Where(d => bridgeIds.Contains(d.Id))
            .ToDictionary(d => d.Id, d => d.Macs.ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal);

        // Ports of T on which one of the MACs is learned.
        HashSet<int> PortsSeeing(string t, HashSet<string> macs) =>
            macs.SelectMany(m => macPorts.GetValueOrDefault(m) ?? []).Where(k => k.Device == t).Select(k => k.IfIndex).ToHashSet();

        // At (S, p) x is only seen through if another read switch T is also learned there and T sees the MAC of x on a port
        // that does not lead to S (x hangs behind T). If T does not know the MACs of S, that says nothing.
        bool Behind((string Device, int IfIndex) key, string x, string mac)
        {
            var set = portMacs[key];
            foreach (var (t, tMacs) in bridgeMacs)
            {
                if (t == x || t == key.Device || !tMacs.Any(set.Contains)) continue;
                var towardS = PortsSeeing(t, bridgeMacs[key.Device]);
                if (towardS.Count > 0 && macPorts[mac].Any(k => k.Device == t && !towardS.Contains(k.IfIndex))) return true;
            }
            return false;
        }

        var attached = new Dictionary<(string Device, int IfIndex), SortedSet<string>>();
        foreach (var x in devices)
        {
            var own = x.Macs.ToHashSet(StringComparer.Ordinal);
            var chosen = new SortedSet<(string Device, int IfIndex)>();
            var unclearMacs = new SortedSet<string>(StringComparer.Ordinal);
            var unclearPorts = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var mac in own.Order(StringComparer.Ordinal))
            {
                if (!macPorts.TryGetValue(mac, out var keys)) continue;
                var found = keys
                    .Where(k => k.Device != x.Id && !confirmedPairs.Contains(Pair(k.Device, x.Id))
                                // Port with a neighbor to another device: the MAC is only seen through.
                                && !(portNeighbors.GetValueOrDefault(k)?.Any(t => t != x.Id) ?? false)
                                && !Behind(k, x.Id, mac))
                    .Select(k => (Key: k, Others: nonVm[k] - own.Count(m => !vmMacs.Contains(m) && portMacs[k].Contains(m))))
                    .ToList();
                if (found.Count == 0) continue;
                // A switch is connected to several switches if it sees each of them on a different port of its own.
                if (found.Count > 1 && bridgeMacs.ContainsKey(x.Id)
                    && found.Select(f => PortsSeeing(x.Id, bridgeMacs[f.Key.Device])).ToList() is var sides
                    && sides.All(p => p.Count > 0) && sides.Sum(p => p.Count) == sides.SelectMany(p => p).Distinct().Count())
                {
                    foreach (var f in found) chosen.Add(f.Key);
                    continue;
                }
                var access = found.Where(f => f.Others < threshold[f.Key.Device]).ToList();
                if (access.Count == 1) chosen.Add(access[0].Key);
                else if (access.Count == 0 && found.Count == 1) chosen.Add(found[0].Key);
                else
                {
                    unclearMacs.Add(mac);
                    foreach (var f in found) unclearPorts.Add($"{byId[f.Key.Device].Main.Label} {PortName(byId, f.Key)}");
                }
            }
            if (unclearMacs.Count > 0)
                graph.Ambiguous.Add((x.Main.Label, Tr($"MAC {string.Join(", ", unclearMacs)} on several ports: "
                                                      + $"{string.Join(", ", unclearPorts)}")));
            foreach (var key in chosen)
            {
                if (!attached.TryGetValue(key, out var list)) attached[key] = list = new(StringComparer.Ordinal);
                list.Add(x.Id);
            }
        }
        var derived = new List<MapLink>();
        foreach (var ((dev, ifIndex), list) in attached.OrderBy(kv => kv.Key.Device, StringComparer.Ordinal).ThenBy(kv => kv.Key.IfIndex))
        {
            var known = list.SelectMany(id => byId[id].Macs).ToHashSet(StringComparer.Ordinal);
            var others = portMacs[(dev, ifIndex)].Count(m => !vmMacs.Contains(m) && !known.Contains(m));
            // If a read switch hangs on the port, it explains the many MACs: no note about an unmanaged one.
            var viaSwitch = list.Any(bridgeMacs.ContainsKey);
            foreach (var id in list)
                derived.Add(new MapLink(dev, PortName(byId, (dev, ifIndex)), id, null, MapLinkSource.MacTable)
                {
                    Note = viaSwitch ? null
                        : list.Count > 1 ? Tr("several known systems on this port: probably an unmanaged switch in between")
                        : others >= threshold[dev] ? Tr($"Port with {others} further MAC addresses: probably an unmanaged switch in "
                                                        + $"between")
                        : null,
                });
        }
        links.AddRange(MergeOpposite(derived));

        // ---------- Nodes ----------
        // Root bridge: the device reports it itself, or another one names its MAC (also for unread neighbors).
        var rootMacs = devices.Select(d => Mac(Str(d.Snmp?["stp"], "rootBridge"))).OfType<string>().ToHashSet(StringComparer.Ordinal);
        foreach (var d in devices)
        {
            var main = d.Main;
            var endpoints = 0;
            if (d.Snmp is not null)
                // Endpoints: unknown MACs on access ports, i.e. without neighbors, without another read switch behind and
                // below the uplink threshold (counted as in the assignment: without VM MACs and known systems).
                endpoints = portMacs
                    .Where(kv => kv.Key.Device == d.Id && !portNeighbors.ContainsKey(kv.Key)
                                 && !bridgeMacs.Any(b => b.Key != d.Id && b.Value.Any(kv.Value.Contains))
                                 && kv.Value.Count(m => !vmMacs.Contains(m) && !macOwner.ContainsKey(m)) < threshold[d.Id])
                    .SelectMany(kv => kv.Value).Distinct(StringComparer.Ordinal)
                    .Count(m => !vmMacs.Contains(m) && !macOwner.ContainsKey(m));
            graph.Nodes.Add(new MapNode(d.Id, main.Label, main.Kind)
            {
                Detail = d.Parts.OrderBy(p => p.Rank).Select(p => p.Detail).FirstOrDefault(x => x is not null),
                Key = main.Key ?? d.Parts.Select(p => p.Key).FirstOrDefault(k => k is not null),
                StpRoot = Bool(d.Snmp?["stp"], "isRoot") == true || d.Snmp is not null && rootMacs.Overlaps(d.Macs),
                Endpoints = endpoints,
            });
        }
        foreach (var (id, node) in unread)
            graph.Nodes.Add(id.StartsWith("nb:mac:", StringComparison.Ordinal) && rootMacs.Contains(id["nb:mac:".Length..]) ? node with { StpRoot = true } : node);

        var labels = graph.Nodes.ToDictionary(n => n.Id, n => n.Label, StringComparer.Ordinal);
        graph.Links.AddRange(links
            .OrderBy(l => labels[l.A], StringComparer.OrdinalIgnoreCase).ThenBy(l => l.A, StringComparer.Ordinal)
            .ThenBy(l => l.PortA, PortComparer.Instance).ThenBy(l => labels[l.B], StringComparer.OrdinalIgnoreCase)
            .ThenBy(l => l.B, StringComparer.Ordinal));
        graph.Nodes.Sort((a, b) => string.CompareOrdinal(a.Id, b.Id));
        return graph;
    }

    // ---------- Devices from the raw data ----------

    private static void AddCandidates(CollectorOutput o, List<Candidate> list, HashSet<string> vmMacs, HashSet<string> snmpRead)
    {
        var d = o.Data;
        if (o.Collector == "netcli" && d["netcli"] is JsonObject cli)
        {
            var sys = cli["system"];
            // Without SNMP: neighbors from LLDP/CDP of the CLI in the same form as with SNMP (without ifIndex, ports only by
            // name).
            var snmpLike = snmpRead.Contains(o.Target) ? null : new JsonObject
            {
                ["system"] = new JsonObject { ["name"] = Str(sys, "hostname"), ["vendor"] = Str(cli, "vendor") },
                ["neighbors"] = new JsonArray(Rows(cli, "neighbors").Select(n => (JsonNode)new JsonObject
                {
                    ["protocol"] = Str(n, "protocol"),
                    ["localPort"] = Str(n, "localPort"),
                    ["name"] = Str(n, "name"),
                    ["chassisId"] = Mac(Str(n, "chassisId")) ?? Str(n, "chassisId"),
                    ["port"] = Str(n, "port"),
                    ["address"] = Str(n, "address"),
                }).ToArray()),
                ["ports"] = new JsonArray(),
            };
            var c = new Candidate($"cli:{o.Target}", Str(sys, "hostname") ?? o.HostName ?? o.Target, MapNodeKind.Network, 0)
            {
                Detail = Str(sys, "model") ?? Str(cli, "vendor"),
                Key = SectionKeys.Output(o),
                Snmp = snmpLike,
            };
            AddMac(c, Str(sys, "baseMac"));
            AddIp(c, o.Target);
            foreach (var a in Rows(cli, "addresses")) AddIp(c, Str(a, "address"));
            AddSerial(c, Str(sys, "serial"));
            list.Add(c);
            return;
        }
        if (o.Collector == "snmp" && d["snmp"] is JsonObject snmp)
        {
            var sys = snmp["system"];
            var cls = Str(snmp, "class");
            var kind = cls switch { "ups" => MapNodeKind.Ups, "storage" => MapNodeKind.Storage, _ => MapNodeKind.Network };
            var chassis = Rows(snmp, "entities").FirstOrDefault(e => Str(e, "class") == "chassis");
            // Only a device with bridge data is certainly a switch; a server with SNMP service keeps name and section from WMI.
            var bridge = Str(sys, "bridgeMac") is not null || Rows(snmp, "macTable").Any() || Rows(snmp, "neighbors").Any();
            var c = new Candidate($"snmp:{o.Target}", Str(sys, "name") ?? o.HostName ?? o.Target, kind, bridge ? 0 : 2)
            {
                Detail = Str(chassis, "model") ?? Str(snmp["ups"], "model") ?? Str(sys, "vendor"),
                Key = SectionKeys.Output(o),
                Snmp = snmp,
            };
            AddMac(c, Str(sys, "bridgeMac"));
            foreach (var p in Rows(snmp, "ports")) AddMac(c, Str(p, "mac"));
            AddIp(c, o.Target);
            foreach (var a in Rows(snmp, "addresses")) AddIp(c, Str(a, "address"));
            list.Add(c);
            return;
        }
        if (o.Collector == "windows" && d["os"] is not null)
        {
            var cs = d["computerSystem"];
            var macs = Rows(d, "networkAdapters").Select(n => Mac(Str(n, "MACAddress"))).OfType<string>();
            if (DocumentBuilder.IsVirtual(cs))
            {
                // VMs do not belong on the physical map; their MACs do not count as endpoints on the host's port.
                vmMacs.UnionWith(macs);
                return;
            }
            var hyperV = d["hyperV"] is JsonObject;
            var c = new Candidate($"win:{o.Target}", Str(cs, "DNSHostName") ?? Str(cs, "Name") ?? o.HostName ?? o.Target,
                hyperV ? MapNodeKind.Hypervisor : MapNodeKind.Server, 1)
            {
                Detail = Str(d["os"], "Caption")?.Replace("Microsoft ", "", StringComparison.Ordinal),
                Key = SectionKeys.Output(o),
            };
            foreach (var m in macs) c.Macs.Add(m);
            foreach (var n in Rows(d, "networkAdapters"))
                foreach (var ip in Rows(n, "IPAddress")) AddIp(c, ip.ToString());
            AddIp(c, o.Target);
            AddSerial(c, Str(d["bios"], "SerialNumber"));
            list.Add(c);
            return;
        }
        if (o.Collector == "redfish" && d["redfish"] is JsonObject rf)
        {
            var systems = Rows(rf, "systems").ToList();
            for (var i = 0; i < systems.Count; i++)
            {
                var sys = systems[i];
                var c = new Candidate($"bmc:{o.Target}:{i}", Str(sys, "hostName") is { Length: > 0 } h ? h : $"Server {Str(sys, "model") ?? o.Target}",
                    MapNodeKind.Server, 3)
                {
                    Detail = string.Join(" ", new[] { Str(sys, "manufacturer"), Str(sys, "model") }.Where(x => !string.IsNullOrWhiteSpace(x))) is { Length: > 0 } t ? t : null,
                    Key = i == 0 ? SectionKeys.Output(o) : null,
                };
                foreach (var n in Rows(sys, "ethernet")) AddMac(c, Str(n, "mac"));
                AddSerial(c, Str(sys, "serialNumber"));
                AddSerial(c, Str(sys, "serviceTag"));
                // The BMC is connected to the network with its own port; it belongs to the first system (multi-node chassis:
                // see hardware chapter).
                if (i == 0)
                {
                    AddIp(c, o.Target);
                    foreach (var m in Rows(rf, "managers"))
                        foreach (var n in Rows(m, "ethernet"))
                        {
                            AddMac(c, Str(n, "mac"));
                            foreach (var a in Rows(n, "ipv4")) AddIp(c, Str(a, "address"));
                        }
                }
                list.Add(c);
            }
            return;
        }
        if (IsVsphere(o) && d["vsphere"] is JsonObject vs)
        {
            foreach (var h in Rows(vs, "hosts"))
            {
                if (Str(h, "name") is not { } name) continue;
                var c = new Candidate(HostId("esx", o, name), name, MapNodeKind.Hypervisor, 1)
                {
                    Detail = Str(h, "product") ?? Str(h, "model"),
                };
                foreach (var p in Rows(h, "pnics")) AddMac(c, Str(p, "mac"));
                foreach (var v in Rows(h, "vmkernel"))
                {
                    AddMac(c, Str(v, "mac"));
                    AddIp(c, Str(v, "ip"));
                }
                AddSerial(c, Str(h, "serialNumber"));
                AddSerial(c, Str(h, "serviceTag"));
                list.Add(c);
            }
            CollectNicMacs(vs["vms"], vmMacs);
            return;
        }
        if (o.Collector == "proxmox" && d["proxmox"] is JsonObject pve)
        {
            foreach (var n in Rows(pve, "nodes"))
            {
                if (Str(n, "name") is not { } name) continue;
                var c = new Candidate(HostId("pve", o, name), name, MapNodeKind.Hypervisor, 1) { Detail = "Proxmox VE" };
                foreach (var i in Rows(n, "network"))
                    AddIp(c, Str(i, "cidr")?.Split('/')[0]);
                list.Add(c);
            }
            CollectNicMacs(pve["guests"], vmMacs);
            return;
        }
        if (o.Collector == "linux" && d["linux"] is JsonObject lx)
        {
            var nics = LinuxInterfaces(lx).ToList();
            if (Str(lx["host"], "virtualization") is not null)
            {
                // As with Windows: guests not on the physical map, their MACs on the host port not counted as endpoints.
                foreach (var n in nics) AddMacTo(vmMacs, Str(n, "mac"));
                return;
            }
            var c = new Candidate($"linux:{o.Target}", Str(lx["host"], "fqdn") ?? Str(lx["host"], "hostname") ?? o.HostName ?? o.Target,
                MapNodeKind.Server, 1)
            {
                Detail = Str(lx["os"], "name"),
                Key = SectionKeys.Output(o),
            };
            foreach (var n in nics)
            {
                AddMac(c, Str(n, "mac"));
                foreach (var a in Rows(n, "addresses")) AddIp(c, a.ToString().Split('/')[0]);
            }
            AddIp(c, o.Target);
            AddSerial(c, Str(lx["hardware"], "serial"));
            list.Add(c);
        }
    }

    /// <summary>
    /// Interfaces of a Linux system without container and VM bridges (docker0, br-…, veth…, virbr…): their networks exist only
    /// within the machine, and their MACs appear on no switch port.
    /// </summary>
    internal static IEnumerable<JsonNode> LinuxInterfaces(JsonNode? linux) =>
        Rows(linux, "interfaces").Where(n => Str(n, "name") is { } name
            && !LinuxInternalPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal)));

    private static readonly string[] LinuxInternalPrefixes =
    [
        "docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "podman", "lxc", "tap", "fwpr", "fwln", "fwbr",
        // VPN and overlay networks (Tailscale 100.64/10 would otherwise be a subnet of the map)
        "tun", "wg", "tailscale", "zt", "kube-", "cilium", "weave", "vxlan", "ve-",
    ];

    private static void AddMacTo(HashSet<string> set, string? text)
    {
        if (Mac(text) is { } m) set.Add(m);
    }

    /// <summary>
    /// Hypervisor host from an output: with target, because standalone Proxmox servers are all named "pve" out of the box. The
    /// same host from two outputs is merged via MAC or serial number.
    /// </summary>
    internal static string HostId(string prefix, CollectorOutput o, string name) => $"{prefix}:{o.Target}:{name.ToLowerInvariant()}";

    private static void CollectNicMacs(JsonNode? vms, HashSet<string> macs)
    {
        foreach (var vm in vms as JsonArray ?? [])
            foreach (var nic in Rows(vm, "nics"))
                if (Mac(Str(nic, "mac")) is { } m) macs.Add(m);
    }

    private static void AddMac(Candidate c, string? text)
    {
        if (Mac(text) is { } m) c.Macs.Add(m);
    }

    private static void AddIp(Candidate c, string? text)
    {
        // Only real individual addresses; 0.0.0.0, loopback and link-local connect nothing.
        if (IPAddress.TryParse(text, out var ip) && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.IsIPv6LinkLocal
            && !(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.GetAddressBytes() is [169, 254, ..]))
            c.Ips.Add(ip.ToString());
    }

    private static void AddSerial(Candidate c, string? serial)
    {
        // Vendors' placeholders ("To Be Filled By O.E.M.", "System Serial Number", "0", "123456789") connect nothing.
        var s = serial?.Trim();
        if (s is { Length: >= 5 } && !s.Contains(' ', StringComparison.Ordinal) && s.Distinct().Count() > 1 && !PlaceholderSerials.Contains(s))
            c.Serials.Add(s);
    }

    /// <summary>MAC uniformly as "AA:BB:CC:DD:EE:FF" from "aa-bb-…", "aabb.ccdd.eeff" or "aa:bb:…"; all-zero, broadcast and
    /// multicast addresses are excluded.</summary>
    internal static string? Mac(string? text)
    {
        if (text is null) return null;
        var hex = new string(text.Where(Uri.IsHexDigit).ToArray());
        var separators = text.Count(ch => !Uri.IsHexDigit(ch));
        if (hex.Length != 12 || separators > 5 || text.Any(ch => !Uri.IsHexDigit(ch) && ch is not (':' or '-' or '.' or ' '))) return null;
        var bytes = Convert.FromHexString(hex);
        if (bytes.All(b => b == 0) || (bytes[0] & 1) == 1) return null;
        return string.Join(':', bytes.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }

    /// <summary>Locally administered MAC (bit 2 in the first byte: Npcap, NLB, containers) or prefix of a virtual
    /// adapter.</summary>
    internal static bool IsVirtualMac(string mac) =>
        (Convert.ToByte(mac[..2], 16) & 2) != 0 || VirtualOuis.Contains(mac[..8]);

    // ---------- Merging ----------

    /// <summary>
    /// Candidates with a shared MAC or serial number are one device (server with BMC, Windows host, ESXi). Virtual MACs do not
    /// merge: the Npcap loopback adapter has the same one on every machine.
    /// </summary>
    private static List<Device> Merge(List<Candidate> candidates)
    {
        var parent = Enumerable.Range(0, candidates.Count).ToArray();
        int Find(int i) => parent[i] == i ? i : parent[i] = Find(parent[i]);
        void Union(int a, int b)
        {
            var (ra, rb) = (Find(a), Find(b));
            if (ra != rb) parent[Math.Max(ra, rb)] = Math.Min(ra, rb);
        }
        var first = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < candidates.Count; i++)
            foreach (var id in candidates[i].Macs.Where(m => !IsVirtualMac(m)).Select(m => "mac:" + m)
                         .Concat(candidates[i].Serials.Select(s => "sn:" + s)))
                if (first.TryGetValue(id, out var j)) Union(i, j);
                else first[id] = i;
        return Enumerable.Range(0, candidates.Count).GroupBy(Find)
            .Select(g => g.Select(i => candidates[i]).ToList())
            .Select(parts => new Device { Id = parts.OrderBy(p => p.Rank).ThenBy(p => p.Id, StringComparer.Ordinal).First().Id, Parts = parts })
            .OrderBy(d => d.Id, StringComparer.Ordinal).ToList();
    }

    /// <summary>Identifier → device; an identifier that two devices name is not unique and is dropped.</summary>
    private static Dictionary<string, Device> Owners(List<Device> devices, Func<Device, IEnumerable<string>> ids)
    {
        var result = new Dictionary<string, Device>(StringComparer.Ordinal);
        var ambiguous = new HashSet<string>(StringComparer.Ordinal);
        foreach (var d in devices)
            foreach (var id in ids(d).Distinct(StringComparer.Ordinal))
                if (!result.TryAdd(id, d) && result[id] != d) ambiguous.Add(id);
        foreach (var id in ambiguous) result.Remove(id);
        return result;
    }

    // ---------- Neighbors ----------

    /// <summary>
    /// Neighbor to device: chassis MAC, otherwise management address; otherwise an unread device (once per chassis ID/name).
    /// <c>Created</c> is the new box if this identifier did not exist yet; the caller decides whether to take it over.
    /// </summary>
    private static (string? Id, MapNode? Created) Resolve(JsonNode n, Dictionary<string, Device> macOwner, Dictionary<string, Device> ipOwner,
        SortedDictionary<string, MapNode> unread)
    {
        // As MAC only in MAC notation (the reader writes subtype 4 that way); a local ID of twelve hex characters, such as a
        // serial number, is not one.
        var chassisText = Str(n, "chassisId");
        var chassisMac = chassisText is { Length: > 12 } ? Mac(chassisText) : null;
        if (chassisMac is not null && macOwner.TryGetValue(chassisMac, out var byMac)) return (byMac.Id, null);
        if (Str(n, "address") is { } addr && ipOwner.TryGetValue(addr, out var byIp)) return (byIp.Id, null);
        var name = Str(n, "name");
        var id = chassisMac is not null ? $"nb:mac:{chassisMac}"
            : chassisText is not null ? $"nb:id:{chassisText}"
            : name is not null ? $"nb:name:{name.ToLowerInvariant()}"
            : Str(n, "address") is { } a ? $"nb:ip:{a}" : null;
        if (id is null || unread.ContainsKey(id)) return (id, null);
        var description = Str(n, "description");
        return (id, new MapNode(id, name ?? chassisText ?? Str(n, "address")!, MapNodeKind.Unread)
        {
            Detail = description is null ? null : description.Length > DetailLength ? description[..DetailLength].TrimEnd() + "…" : description,
        });
    }

    /// <summary>Name without domain, lowercase ("SEP0011.firma.local" → "sep0011"); addresses stay whole.</summary>
    private static string? ShortName(string? name)
    {
        var n = name?.Trim();
        if (string.IsNullOrEmpty(n)) return null;
        return (IPAddress.TryParse(n, out _) ? n : n.Split('.')[0]).ToLowerInvariant();
    }

    /// <summary>
    /// If both sides report the same connection, one remains (two-sided). If a device reports the same neighbor on the same
    /// port via LLDP and CDP, LLDP remains, even if the other side is already assigned.
    /// </summary>
    private static List<MapLink> Deduplicate(List<MapLink> links, Dictionary<string, Device> devices)
    {
        var result = new List<MapLink>();
        foreach (var l in links.OrderBy(l => l.Source).ThenBy(l => l.A, StringComparer.Ordinal).ThenBy(l => l.PortA, StringComparer.Ordinal))
        {
            if (result.Any(r => r.A == l.A && r.B == l.B && SamePort(devices, l.A, r.PortA, l.PortA)
                                || r.BothSides && r.A == l.B && r.B == l.A && SamePort(devices, l.A, r.PortB, l.PortA)))
                continue;
            var i = result.FindIndex(r => !r.BothSides && r.A == l.B && r.B == l.A
                                          && SamePort(devices, l.A, l.PortA, r.PortB) && SamePort(devices, l.B, r.PortA, l.PortB));
            if (i >= 0)
            {
                var r = result[i];
                result[i] = r with
                {
                    BothSides = true, PortA = r.PortA ?? l.PortB, PortB = l.PortA ?? r.PortB,
                    Blocked = r.Blocked || l.Blocked, Lag = r.Lag ?? l.Lag,
                };
            }
            else result.Add(l);
        }
        return result;
    }

    /// <summary>
    /// How the other side names a port (ifName, ifDescr, ifAlias, LLDP description, ifIndex as with Juniper, or the port MAC)
    /// is inconsistent. If one side is missing (port cannot be assigned), only the device pair decides.
    /// </summary>
    private static bool SamePort(Dictionary<string, Device> devices, string deviceId, string? actual, string? reported)
    {
        if (actual is null || reported is null) return true;
        if (string.Equals(actual, reported, StringComparison.OrdinalIgnoreCase)) return true;
        var snmp = devices.GetValueOrDefault(deviceId)?.Snmp;
        var reportedMac = Mac(reported);
        return Rows(snmp, "ports").Any(p => string.Equals(Str(p, "name"), actual, StringComparison.OrdinalIgnoreCase)
                                            && (new[] { Str(p, "description"), Str(p, "alias") }.Any(x => string.Equals(x, reported, StringComparison.OrdinalIgnoreCase))
                                                || Int(p, "ifIndex") is { } i && i.ToString(CultureInfo.InvariantCulture) == reported
                                                || reportedMac is not null && Mac(Str(p, "mac")) == reportedMac));
    }

    /// <summary>If two switches see each other in the MAC table, that is one connection with both ports.</summary>
    private static IEnumerable<MapLink> MergeOpposite(List<MapLink> derived)
    {
        var used = new HashSet<MapLink>();
        foreach (var l in derived)
        {
            if (used.Contains(l)) continue;
            var fromA = derived.Where(x => x.A == l.A && x.B == l.B).ToList();
            var fromB = derived.Where(x => x.A == l.B && x.B == l.A).ToList();
            if (fromA.Count == 1 && fromB.Count == 1)
            {
                used.Add(fromB[0]);
                yield return l with { PortB = fromB[0].PortA, BothSides = true, Note = l.Note ?? fromB[0].Note };
            }
            else yield return l;
        }
    }

    // ---------- Helpers ----------

    private static (string, string) Pair(string a, string b) => string.CompareOrdinal(a, b) < 0 ? (a, b) : (b, a);

    private static Dictionary<int, JsonNode> Ports(JsonObject snmp)
    {
        var result = new Dictionary<int, JsonNode>();
        foreach (var p in Rows(snmp, "ports"))
            if (Int(p, "ifIndex") is { } i) result.TryAdd(i, p);
        return result;
    }

    /// <summary>LAG member → aggregation (that is usually where the MAC table learns).</summary>
    private static int Aggregate(Dictionary<int, JsonNode> ports, int ifIndex) =>
        Int(ports.GetValueOrDefault(ifIndex), "lag") ?? ifIndex;

    private static string PortName(Dictionary<string, Device> devices, (string Device, int IfIndex) key) =>
        Str(Rows(devices[key.Device].Snmp, "ports").FirstOrDefault(p => Num(p, "ifIndex") == key.IfIndex), "name")
        ?? $"ifIndex {key.IfIndex}";

    /// <summary>Sort port names naturally (Gi1/0/2 before Gi1/0/10).</summary>
    internal sealed class PortComparer : IComparer<string?>
    {
        public static readonly PortComparer Instance = new();

        public int Compare(string? x, string? y)
        {
            if (x is null || y is null) return x is null ? (y is null ? 0 : -1) : 1;
            var (i, j) = (0, 0);
            while (i < x.Length && j < y.Length)
            {
                if (char.IsAsciiDigit(x[i]) && char.IsAsciiDigit(y[j]))
                {
                    var (si, sj) = (i, j);
                    while (i < x.Length && char.IsAsciiDigit(x[i])) i++;
                    while (j < y.Length && char.IsAsciiDigit(y[j])) j++;
                    var a = x[si..i].TrimStart('0');
                    var b = y[sj..j].TrimStart('0');
                    var c = a.Length != b.Length ? a.Length.CompareTo(b.Length) : string.CompareOrdinal(a, b);
                    if (c != 0) return c;
                }
                else
                {
                    var c = char.ToUpperInvariant(x[i]).CompareTo(char.ToUpperInvariant(y[j]));
                    if (c != 0) return c;
                    i++;
                    j++;
                }
            }
            return (x.Length - i).CompareTo(y.Length - j);
        }
    }
}

/// <summary>Keys of the device sections in the document, so that the map can link to them.</summary>
internal static class SectionKeys
{
    public static string Output(CollectorOutput o) => $"{o.Collector}:{o.Target}";
}
