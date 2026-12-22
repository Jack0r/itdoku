using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Router interface in a subnet.</summary>
public sealed record MapGateway(string RouterId, string Router, string Interface, string Address, bool RoutingKnown);

/// <summary>An IPv4 subnet of the logical view.</summary>
public sealed class MapSubnet(string cidr)
{
    public string Cidr { get; } = cidr;
    /// <summary>VLAN, derived from the name of the VLAN interface (e.g. "Vlan10"); null if none or contradictory.</summary>
    public int? Vlan { get; internal set; }
    /// <summary>Contradictory VLANs from the interface names (otherwise empty).</summary>
    public List<int> VlanConflict { get; } = [];
    public List<MapGateway> Gateways { get; } = [];
    /// <summary>Default gateways that systems in this subnet have configured (including routers not read).</summary>
    public SortedSet<string> ReportedGateways { get; } = new(StringComparer.Ordinal);
    /// <summary>
    /// Known systems with an address in the subnet (Windows also as VM, hypervisor, BMC, SNMP devices that do not route); equal
    /// names of different systems with their address.
    /// </summary>
    public List<string> Systems { get; } = [];
}

/// <summary>
/// Logical view: subnets from the addresses with mask, routers and which interface is in which subnet. Pure function. A router
/// is an SNMP network device with addresses in at least two subnets that does not explicitly report that it does not route
/// (ipForwarding); UPSs, storage systems and servers or hypervisors with an SNMP service are not routers. The VLAN of a subnet
/// is only derived from the interface name.
/// </summary>
internal static partial class LogicalMap
{
    /// <param name="Overlaps">Subnets that contain another one (usually a wrong mask): (larger, contained).</param>
    /// <param name="Systems">Distinct devices with an address in one of the subnets.</param>
    public sealed record Result(NetworkGraph Graph, List<MapSubnet> Subnets, List<(string Outer, string Inner)> Overlaps, int Systems);

    private sealed record Address(string DeviceId, string Label, MapNodeKind Kind, string? Key, uint Ip, int Prefix, string? Interface)
    {
        /// <summary>SNMP only: ipForwarding (true = routes, false = explicitly does not route, null = unknown).</summary>
        public bool? Forwarding { get; init; }
        /// <summary>Default gateways configured by the system (Windows, Proxmox, BMC).</summary>
        public IReadOnlyList<uint> Gateways { get; init; } = [];
        public (uint Net, int Prefix) Subnet => (Ip & Mask(Prefix), Prefix);
        /// <summary>Prefixes from /8 to /31; host addresses (/32) and loopbacks connect nothing.</summary>
        public bool InSubnet => Prefix is >= 8 and <= 31 && !IsLoopback(Ip);
    }

    public static Result Build(IReadOnlyList<CollectorOutput> outputs)
    {
        var ordered = outputs.OrderBy(o => o.Collector, StringComparer.Ordinal).ThenBy(o => o.Target, StringComparer.Ordinal).ToList();
        var addresses = new List<Address>();
        var systemTargets = new HashSet<uint>();
        foreach (var o in ordered.Where(o => o.Collector != "snmp"))
            if (Collect(o, addresses) && Parse(o.Target) is { } t && !IsLoopback(t) && !NetworkMap.IsVsphere(o)) systemTargets.Add(t);
        var systemIps = addresses.Where(a => !IsLoopback(a.Ip)).Select(a => a.Ip).Concat(systemTargets).ToHashSet();
        AddSnmp(ordered.Where(o => o.Collector == "snmp" && o.Data["snmp"] is JsonObject).ToList(), addresses, systemIps, systemTargets);
        var inSubnets = addresses.Where(a => a.InSubnet).ToList();

        var subnets = new SortedDictionary<(uint Net, int Prefix), MapSubnet>();
        foreach (var a in inSubnets)
            if (!subnets.ContainsKey(a.Subnet)) subnets[a.Subnet] = new MapSubnet($"{Text(a.Subnet.Net)}/{a.Subnet.Prefix}");

        var routers = inSubnets.Where(a => a.Kind == MapNodeKind.Network && a.Forwarding != false)
            .GroupBy(a => a.DeviceId)
            .Where(g => g.Select(a => a.Subnet).Distinct().Count() >= 2)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        var routerIps = inSubnets.Where(a => routers.ContainsKey(a.DeviceId)).Select(a => a.Ip).ToHashSet();

        var graph = new NetworkGraph();
        foreach (var r in routers.Values.OrderBy(r => r.DeviceId, StringComparer.Ordinal))
            graph.Nodes.Add(new MapNode(r.DeviceId, r.Label, MapNodeKind.Network)
            {
                Key = r.Key,
                Detail = r.Forwarding == true ? Tr("Router / layer 3") : Tr("Routing unknown"),
            });

        foreach (var (key, s) in subnets)
        {
            var here = inSubnets.Where(a => a.Subnet == key).ToList();
            foreach (var a in here.Where(a => routers.ContainsKey(a.DeviceId)))
                s.Gateways.Add(new MapGateway(a.DeviceId, a.Label, a.Interface ?? "", Text(a.Ip), a.Forwarding == true));
            foreach (var gw in here.SelectMany(a => a.Gateways).Where(g => (g & Mask(key.Prefix)) == key.Net))
                s.ReportedGateways.Add(routerIps.Contains(gw) ? Text(gw) : Tr($"{Text(gw)} (not a router that was read)"));

            // VLAN: names of the router interfaces take precedence; if the names contradict each other, none is assumed.
            var vlans = here.Where(a => routers.ContainsKey(a.DeviceId)).Select(a => VlanOf(a)).OfType<int>().ToHashSet();
            if (vlans.Count == 0) vlans = here.Select(a => VlanOf(a)).OfType<int>().ToHashSet();
            if (vlans.Count == 1) s.Vlan = vlans.Single();
            else s.VlanConflict.AddRange(vlans.Order());

            // Systems: once per device; if different devices have the same name (factory names such as "pve"), with address.
            var devices = here.Where(a => !routers.ContainsKey(a.DeviceId)).GroupBy(a => a.DeviceId).Select(g => g.First()).ToList();
            foreach (var byName in devices.GroupBy(a => a.Label, StringComparer.OrdinalIgnoreCase))
                if (byName.Count() == 1) s.Systems.Add(byName.First().Label);
                else s.Systems.AddRange(byName.Select(a => $"{a.Label} ({Text(a.Ip)})"));
            s.Systems.Sort(StringComparer.OrdinalIgnoreCase);

            var id = SubnetId(s);
            var detail = string.Join(" · ", new[]
            {
                s.Vlan is { } v ? Tr($"VLAN {v} (derived)") : null,
                s.Systems.Count switch { 0 => null, 1 => "1 System", var n => Tr($"{n} systems") },
            }.Where(t => t is not null));
            graph.Nodes.Add(new MapNode(id, s.Cidr, MapNodeKind.Subnet) { Detail = detail.Length > 0 ? detail : null });
            foreach (var g in s.Gateways.Distinct())
                graph.Links.Add(new MapLink(g.RouterId, g.Interface.Length > 0 ? $"{g.Interface} {g.Address}" : g.Address, id, null, MapLinkSource.Address));
        }
        graph.Nodes.Sort((x, y) => string.CompareOrdinal(x.Id, y.Id));

        var overlaps = new List<(string, string)>();
        var keys = subnets.Keys.ToList();
        foreach (var outer in keys)
            foreach (var inner in keys.Where(k => k.Prefix > outer.Prefix && (k.Net & Mask(outer.Prefix)) == outer.Net))
                overlaps.Add((subnets[outer].Cidr, subnets[inner].Cidr));
        return new Result(graph, subnets.Values.ToList(), overlaps, inSubnets.Select(a => a.DeviceId).Distinct(StringComparer.Ordinal).Count());
    }

    internal static string SubnetId(MapSubnet s) => $"net:{s.Cidr}";

    private static int? VlanOf(Address a) => a.Interface is { } name ? VlanFromName(name) : null;

    /// <summary>
    /// SNMP devices. A router without bridge MAC is read per address (see SnmpReader): outputs with a shared address are one
    /// device. A server or hypervisor with an SNMP service is known through its own collector and is not a router: it is
    /// skipped if it was read at the address of a system or carries an address under which a system was read (not already for
    /// any shared address: Docker or VPN networks occur multiple times).
    /// </summary>
    private static void AddSnmp(List<CollectorOutput> snmpOutputs, List<Address> list, HashSet<uint> systemIps, HashSet<uint> systemTargets)
    {
        List<uint> Ips(CollectorOutput o) => Rows(o.Data["snmp"], "addresses").Select(a => Parse(Str(a, "address")))
            .Append(Parse(o.Target)).OfType<uint>().Where(ip => !IsLoopback(ip)).Distinct().ToList();
        var devices = snmpOutputs
            .Where(o => !(Parse(o.Target) is { } t && systemIps.Contains(t)) && !Ips(o).Any(systemTargets.Contains))
            .ToList();

        // Union-find over shared addresses; the identifier is the smallest of the group.
        var parent = Enumerable.Range(0, devices.Count).ToArray();
        int Find(int i) => parent[i] == i ? i : parent[i] = Find(parent[i]);
        var owner = new Dictionary<uint, int>();
        for (var i = 0; i < devices.Count; i++)
            foreach (var ip in Ips(devices[i]))
                if (owner.TryGetValue(ip, out var j)) parent[Find(i)] = Find(j);
                else owner[ip] = i;

        foreach (var group in Enumerable.Range(0, devices.Count).GroupBy(Find))
        {
            var members = group.Select(i => devices[i]).ToList();
            var first = members[0];
            var id = members.Select(o => $"snmp:{o.Target}").Min(StringComparer.Ordinal)!;
            var snmp = first.Data["snmp"];
            var label = Str(Field(snmp, "system"), "name") ?? first.HostName ?? first.Target;
            var kind = members.Select(o => Str(o.Data["snmp"], "class")).FirstOrDefault(c => c is not null) switch
            {
                "ups" => MapNodeKind.Ups,
                "storage" => MapNodeKind.Storage,
                _ => MapNodeKind.Network,
            };
            var forwarding = members.Select(o => Num(o.Data["snmp"], "ipForwarding")).ToList() switch
            {
                var f when f.Contains(1) => true,
                var f when f.Contains(2) => (bool?)false,
                _ => null,
            };
            var seen = new HashSet<(uint, int)>();
            foreach (var o in members)
            {
                var data = o.Data["snmp"];
                var ports = Rows(data, "ports").Where(p => Int(p, "ifIndex") is not null).GroupBy(p => Int(p, "ifIndex")!.Value)
                    .ToDictionary(g => g.Key, g => g.First());
                foreach (var a in Rows(data, "addresses"))
                    if (Parse(Str(a, "address")) is { } ip && PrefixFromMask(Str(a, "mask")) is { } prefix && seen.Add((ip, prefix)))
                    {
                        var iface = Int(a, "ifIndex") is { } i && ports.TryGetValue(i, out var port) ? Str(port, "name") : null;
                        list.Add(new Address(id, label, kind, SectionKeys.Output(first), ip, prefix, iface) { Forwarding = forwarding });
                    }
            }
        }
    }

    /// <returns>Whether the output is a system with addresses (Windows, Linux, Proxmox, ESXi, BMC).</returns>
    private static bool Collect(CollectorOutput o, List<Address> list)
    {
        var d = o.Data;
        if (o.Collector == "windows" && d["os"] is not null)
        {
            var cs = d["computerSystem"];
            var label = Str(cs, "DNSHostName") ?? Str(cs, "Name") ?? o.HostName ?? o.Target;
            foreach (var n in Rows(d, "networkAdapters"))
            {
                // IPAddress and IPSubnet are paired, IPv6 (prefix length as a number) in between. For IPv4 only the dotted
                // mask counts: this way a shifted IPv6 prefix length is never read as an IPv4 mask.
                var ips = Rows(n, "IPAddress").Select(x => x.ToString()).ToList();
                var masks = Rows(n, "IPSubnet").Select(x => x.ToString()).ToList();
                var gateways = Rows(n, "DefaultIPGateway").Select(x => Parse(x.ToString())).OfType<uint>().ToList();
                for (var i = 0; i < ips.Count; i++)
                    if (Parse(ips[i]) is { } ip && i < masks.Count && masks[i].Contains('.', StringComparison.Ordinal) && PrefixFromMask(masks[i]) is { } prefix)
                        list.Add(new Address($"win:{o.Target}", label, MapNodeKind.Server, SectionKeys.Output(o), ip, prefix, null) { Gateways = gateways });
            }
            return true;
        }
        if (NetworkMap.IsVsphere(o) && d["vsphere"] is JsonObject vs)
        {
            foreach (var h in Rows(vs, "hosts"))
                foreach (var v in Rows(h, "vmkernel"))
                    if (Parse(Str(v, "ip")) is { } ip && PrefixFromMask(Str(v, "mask")) is { } prefix && Str(h, "name") is { } name)
                        list.Add(new Address(NetworkMap.HostId("esx", o, name), name, MapNodeKind.Hypervisor, null, ip, prefix, Str(v, "device")));
            return true;
        }
        if (o.Collector == "proxmox" && d["proxmox"] is JsonObject pve)
        {
            foreach (var n in Rows(pve, "nodes"))
                foreach (var i in Rows(n, "network"))
                    // "cidr" is "address/length" or, if Proxmox reports only address and mask, "address/255.255.255.0".
                    if (Str(i, "cidr")?.Split('/') is [var ipText, var mask] && Parse(ipText) is { } ip && PrefixFromMask(mask) is { } prefix
                        && Str(n, "name") is { } name)
                        list.Add(new Address(NetworkMap.HostId("pve", o, name), name, MapNodeKind.Hypervisor, null, ip, prefix, Str(i, "iface"))
                        {
                            Gateways = Parse(Str(i, "gateway")) is { } gw ? [gw] : [],
                        });
            return true;
        }
        if (o.Collector == "linux" && d["linux"] is JsonObject lx)
        {
            var label = Str(lx["host"], "fqdn") ?? Str(lx["host"], "hostname") ?? o.HostName ?? o.Target;
            var defaults = Rows(lx, "routes").Where(r => Str(r, "destination") == "default").ToList();
            foreach (var n in NetworkMap.LinuxInterfaces(lx))
            {
                // Default route via this interface, as per adapter on Windows.
                var gateways = defaults.Where(r => Str(r, "device") == Str(n, "name")).Select(r => Parse(Str(r, "gateway"))).OfType<uint>().ToList();
                foreach (var a in Rows(n, "addresses"))
                    if (a.ToString().Split('/') is [var ipText, var length] && Parse(ipText) is { } ip && PrefixFromMask(length) is { } prefix)
                        list.Add(new Address($"linux:{o.Target}", label, MapNodeKind.Server, SectionKeys.Output(o), ip, prefix, Str(n, "name"))
                        {
                            Gateways = gateways,
                        });
            }
            return true;
        }
        if (o.Collector == "redfish" && d["redfish"] is JsonObject rf)
        {
            var label = $"BMC {o.HostName ?? o.Target}";
            foreach (var m in Rows(rf, "managers"))
                foreach (var n in Rows(m, "ethernet"))
                    foreach (var a in Rows(n, "ipv4"))
                        if (Parse(Str(a, "address")) is { } ip && PrefixFromMask(Str(a, "subnetMask")) is { } prefix)
                            list.Add(new Address($"bmc:{o.Target}", label, MapNodeKind.Server, SectionKeys.Output(o), ip, prefix, null)
                            {
                                Gateways = Parse(Str(a, "gateway")) is { } gw ? [gw] : [],
                            });
            return true;
        }
        return false;
    }

    // ---------- Addresses ----------

    /// <summary>IPv4 in dotted notation with four numbers; without 0.0.0.0/8 and APIPA (169.254/16, self-assigned, connects
    /// nothing).</summary>
    internal static uint? Parse(string? text)
    {
        if (text?.Split('.') is not [var a, var b, var c, var d]) return null;
        uint ip = 0;
        foreach (var part in (string[])[a, b, c, d])
        {
            if (part.Length is 0 or > 3 || !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var value)) return null;
            ip = ip << 8 | value;
        }
        return ip >> 24 == 0 || ip >> 16 == 0xA9FE ? null : ip;
    }

    private static bool IsLoopback(uint ip) => ip >> 24 == 127;

    /// <summary>"255.255.255.0" or "24" → 24; contiguous masks only.</summary>
    internal static int? PrefixFromMask(string? mask)
    {
        if (mask is null) return null;
        if (int.TryParse(mask, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) return n is >= 0 and <= 32 ? n : null;
        // The mask 0.0.0.0 is allowed (Parse rejects it as an address).
        if (mask == "0.0.0.0") return 0;
        if (Parse(mask) is not { } bits) return null;
        var prefix = 32 - System.Numerics.BitOperations.TrailingZeroCount(bits);
        return bits == Mask(prefix) ? prefix : null;
    }

    private static uint Mask(int prefix) => prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);

    private static string Text(uint ip) => $"{ip >> 24}.{(ip >> 16) & 255}.{(ip >> 8) & 255}.{ip & 255}";

    /// <summary>VLAN from the interface name: "Vlan10", "vlan.10", "VLAN 10", "Vlan-interface10" (Comware).</summary>
    internal static int? VlanFromName(string name) =>
        VlanName().Match(name) is { Success: true } m && int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var v)
        && v is >= 1 and <= 4094 ? v : null;

    [GeneratedRegex(@"^\s*vlan(?:-?interface)?[\s._-]*(\d{1,4})\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VlanName();
}
