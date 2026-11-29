using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Art eines Kastens; <see cref="Subnet"/> nur in der logischen Ansicht.</summary>
public enum MapNodeKind { Network, Server, Hypervisor, Storage, Ups, Unread, Subnet }

/// <summary>Ein Gerät der Karte. <see cref="Key"/> verweist auf seinen Abschnitt im Dokument (siehe <see cref="Section.Key"/>).</summary>
public sealed record MapNode(string Id, string Label, MapNodeKind Kind)
{
    public string? Detail { get; init; }
    public string? Key { get; init; }
    public bool StpRoot { get; init; }
    /// <summary>MAC-Adressen an Access-Ports, die keinem bekannten System gehören (Endgeräte).</summary>
    public int Endpoints { get; init; }
}

/// <summary>Herkunft einer Verbindung; <see cref="Address"/>: Router-Adresse in einem Subnetz (logische Ansicht).</summary>
public enum MapLinkSource { Lldp, Cdp, MacTable, Address }

/// <summary>Verbindung zweier Geräte. Bei MAC-Tabellen ist A der Switch, an dessen Port B gelernt wurde.</summary>
public sealed record MapLink(string A, string? PortA, string B, string? PortB, MapLinkSource Source)
{
    /// <summary>Beide Seiten melden die Verbindung (LLDP/CDP) bzw. beide MAC-Tabellen sehen sich gegenseitig.</summary>
    public bool BothSides { get; init; }
    /// <summary>STP: Port leitet nicht weiter (blockiert).</summary>
    public bool Blocked { get; init; }
    public string? Lag { get; init; }
    public string? Note { get; init; }
    public bool Derived => Source == MapLinkSource.MacTable;
}

public sealed class NetworkGraph
{
    public List<MapNode> Nodes { get; } = [];
    public List<MapLink> Links { get; } = [];
    /// <summary>Bekannte Systeme, deren MAC-Adresse an mehreren möglichen Ports gesehen wurde (je System eine Zeile).</summary>
    public List<(string Device, string Text)> Ambiguous { get; } = [];

    public MapNode Node(string id) => Nodes.First(n => n.Id == id);
}

/// <summary>
/// Baut aus den Rohdaten eines Laufs den Netzwerkgraphen (physische Sicht). Reine Funktion ohne Netzwerkzugriff.
/// Geräte gelten nur über MAC-Adressen und Seriennummern als dasselbe, nie über Namen allein (Werksnamen wie „switch“
/// kommen mehrfach vor). Verbindungen aus LLDP/CDP sind gemeldet, solche aus MAC-Tabellen abgeleitet.
/// </summary>
internal static class NetworkMap
{
    /// <summary>Nicht gelesene Nachbarn: Text der Herstellerbeschreibung im Kasten.</summary>
    private const int DetailLength = 40;

    /// <summary>Sammler mit vSphere-Rohdaten (Abschnitt „vsphere“), auch der RVTools-Import.</summary>
    internal static bool IsVsphere(CollectorOutput o) => o.Collector is "vcenter" or "esxi" or "rvtools";

    /// <summary>
    /// Herstellerpräfixe virtueller Adapter (Hyper-V, VMware, VirtualBox, Parallels, Xen, Cisco AnyConnect). Solche MACs kommen
    /// auf verschiedenen Rechnern gleich vor (MAC-Pools, VPN-Adapter) und führen deshalb keine Geräte zusammen.
    /// </summary>
    private static readonly HashSet<string> VirtualOuis = new(StringComparer.Ordinal)
        { "00:15:5D", "00:50:56", "00:0C:29", "00:05:69", "08:00:27", "00:1C:42", "00:16:3E", "00:05:9A" };

    /// <summary>Hyper-V vergibt VM-MACs aus diesem Präfix; VM-MACs selbst liest ITDoku dort nicht.</summary>
    private const string HyperVOui = "00:15:5D";

    /// <summary>Seriennummern-Platzhalter der Hersteller (ohne Leerzeichen; solche mit fallen ohnehin weg).</summary>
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
        /// Wer beim Zusammenführen Name, Art und Abschnitt bestimmt: Switch (SNMP mit Bridge-Daten) vor Windows/Hypervisor vor
        /// SNMP ohne Bridge-Daten (Server mit SNMP-Dienst) vor BMC.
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
        // Geräte, die SNMP gelesen hat: Deren Ports, MAC-Tabellen und Nachbarn kommen von dort, nicht aus der SSH-CLI.
        var snmpRead = outputs.Where(o => o.Collector == "snmp" && o.Data["snmp"] is JsonObject).Select(o => o.Target).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var o in outputs.OrderBy(o => o.Collector, StringComparer.Ordinal).ThenBy(o => o.Target, StringComparer.Ordinal))
            AddCandidates(o, candidates, vmMacs, snmpRead);
        // Kennungen eindeutig halten (zwei Ausgaben mit demselben Gerät, etwa ein Cluster-Knoten zweimal gelesen).
        var usedIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in candidates)
            for (var n = 2; !usedIds.Add(c.Id); n++)
                c.Id = $"{c.Id.Split('#')[0]}#{n}";

        var devices = Merge(candidates);
        var byId = devices.ToDictionary(d => d.Id, StringComparer.Ordinal);
        var macOwner = Owners(devices, d => d.Macs);
        var ipOwner = Owners(devices, d => d.Ips);
        // Systeme nur mit IP (Proxmox-Knoten): MAC aus den ARP-Tabellen der Router und Layer-3-Switches.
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
        // Je Switch und Port: zu welchen Geräten der Nachbar gehört (für die MAC-Tabelle: Was dort gelernt ist, kann auch
        // nur durch dieses Gerät hindurch gesehen sein).
        var portNeighbors = new Dictionary<(string Device, int IfIndex), HashSet<string>>();
        // Nicht gelesene LLDP-Nachbarn je Port: Meldet sich dasselbe Gerät dort auch über CDP (nur mit Namen), wird es kein
        // zweiter Kasten. Der Abgleich über den Namen bleibt auf denselben Port beschränkt.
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
                    Lag = Num(port, "lag") is { } lag && ports.GetValueOrDefault((int)lag) is { } agg ? Str(agg, "name") : null,
                });
            }
        }
        links = Deduplicate(links, byId);
        var confirmedPairs = links.Select(l => Pair(l.A, l.B)).ToHashSet();

        // ---------- MAC-Tabellen ----------
        var portMacs = new Dictionary<(string Device, int IfIndex), HashSet<string>>();
        foreach (var s in snmpDevices)
        {
            var ports = Ports(s.Snmp!);
            foreach (var e in Rows(s.Snmp, "macTable"))
                if (Mac(Str(e, "mac")) is { } mac && Num(e, "ifIndex") is { } idx)
                {
                    var key = (s.Id, Aggregate(ports, (int)idx));
                    if (!portMacs.TryGetValue(key, out var set)) portMacs[key] = set = new(StringComparer.Ordinal);
                    set.Add(mac);
                }
        }
        // MAC → Ports, an denen sie gelernt ist (statt für jede MAC alle Ports zu durchsuchen).
        var macPorts = new Dictionary<string, List<(string Device, int IfIndex)>>(StringComparer.Ordinal);
        foreach (var (key, set) in portMacs)
            foreach (var mac in set)
            {
                if (!macPorts.TryGetValue(mac, out var list)) macPorts[mac] = list = [];
                list.Add(key);
            }
        // Hyper-V-Hosts: Ihre VM-MACs liest ITDoku nicht; unbekannte MACs mit dem Hyper-V-Präfix zählen als VM, nicht als Endgerät.
        if (devices.Any(d => d.Parts.Any(p => p.Id.StartsWith("win:", StringComparison.Ordinal) && p.Kind == MapNodeKind.Hypervisor)))
            foreach (var mac in macPorts.Keys)
                if (mac.StartsWith(HyperVOui, StringComparison.Ordinal) && !macOwner.ContainsKey(mac)) vmMacs.Add(mac);
        // Nachbarn an LAG-Mitgliedern gelten für die Aggregation, an der die MAC-Tabelle lernt.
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
        // Gelesene Switches (mit MAC-Tabelle) und ihre eigenen MACs.
        var bridgeIds = portMacs.Keys.Select(k => k.Device).ToHashSet(StringComparer.Ordinal);
        var bridgeMacs = snmpDevices.Where(d => bridgeIds.Contains(d.Id))
            .ToDictionary(d => d.Id, d => d.Macs.ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal);

        // Ports von T, an denen eine der MACs gelernt ist.
        HashSet<int> PortsSeeing(string t, HashSet<string> macs) =>
            macs.SelectMany(m => macPorts.GetValueOrDefault(m) ?? []).Where(k => k.Device == t).Select(k => k.IfIndex).ToHashSet();

        // An (S, p) ist x nur hindurch gesehen, wenn dort auch ein anderer gelesener Switch T gelernt ist und T die MAC von
        // x an einem Port sieht, der nicht zu S führt (x hängt hinter T). Kennt T die MACs von S nicht, sagt das nichts.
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
                                // Port mit Nachbar zu einem anderen Gerät: Die MAC ist nur hindurch gesehen.
                                && !(portNeighbors.GetValueOrDefault(k)?.Any(t => t != x.Id) ?? false)
                                && !Behind(k, x.Id, mac))
                    .Select(k => (Key: k, Others: nonVm[k] - own.Count(m => !vmMacs.Contains(m) && portMacs[k].Contains(m))))
                    .ToList();
                if (found.Count == 0) continue;
                // Ein Switch hängt an mehreren Switches, wenn er jeden davon an einem anderen eigenen Port sieht.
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
                graph.Ambiguous.Add((x.Main.Label, $"MAC {string.Join(", ", unclearMacs)} an mehreren Ports: {string.Join(", ", unclearPorts)}"));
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
            // Hängt ein gelesener Switch am Port, erklärt er die vielen MACs: kein Hinweis auf einen nicht verwalteten.
            var viaSwitch = list.Any(bridgeMacs.ContainsKey);
            foreach (var id in list)
                derived.Add(new MapLink(dev, PortName(byId, (dev, ifIndex)), id, null, MapLinkSource.MacTable)
                {
                    Note = viaSwitch ? null
                        : list.Count > 1 ? "mehrere bekannte Systeme an diesem Port: vermutlich ein nicht verwalteter Switch dazwischen"
                        : others >= threshold[dev] ? $"Port mit {others} weiteren MAC-Adressen: vermutlich ein nicht verwalteter Switch dazwischen"
                        : null,
                });
        }
        links.AddRange(MergeOpposite(derived));

        // ---------- Knoten ----------
        // Root-Bridge: meldet das Gerät selbst, oder ein anderes nennt dessen MAC (auch bei nicht gelesenen Nachbarn).
        var rootMacs = devices.Select(d => Mac(Str(d.Snmp?["stp"], "rootBridge"))).OfType<string>().ToHashSet(StringComparer.Ordinal);
        foreach (var d in devices)
        {
            var main = d.Main;
            var endpoints = 0;
            if (d.Snmp is not null)
                // Endgeräte: unbekannte MACs an Access-Ports, also ohne Nachbarn, ohne einen anderen gelesenen Switch dahinter
                // und unter der Uplink-Schwelle (gezählt wie bei der Zuordnung: ohne VM-MACs und bekannte Systeme).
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

    // ---------- Geräte aus den Rohdaten ----------

    private static void AddCandidates(CollectorOutput o, List<Candidate> list, HashSet<string> vmMacs, HashSet<string> snmpRead)
    {
        var d = o.Data;
        if (o.Collector == "netcli" && d["netcli"] is JsonObject cli)
        {
            var sys = cli["system"];
            // Ohne SNMP: Nachbarn aus LLDP/CDP der CLI in derselben Form wie bei SNMP (ohne ifIndex, Ports nur mit Namen).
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
            // Nur ein Gerät mit Bridge-Daten ist sicher ein Switch; ein Server mit SNMP-Dienst behält Name und Abschnitt aus WMI.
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
                // VMs gehören nicht auf die physische Karte; ihre MACs zählen am Port des Hosts nicht als Endgeräte.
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
                // Der BMC hängt mit eigenem Port am Netz; er gehört zum ersten System (Mehrknoten-Gehäuse: siehe Hardware-Kapitel).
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
                // Wie bei Windows: Gäste nicht auf die physische Karte, ihre MACs am Host-Port nicht als Endgeräte zählen.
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
    /// Schnittstellen eines Linux-Systems ohne Container- und VM-Brücken (docker0, br-…, veth…, virbr…): Deren Netze gibt es
    /// nur innerhalb des Rechners, und ihre MACs stehen an keinem Switch-Port.
    /// </summary>
    internal static IEnumerable<JsonNode> LinuxInterfaces(JsonNode? linux) =>
        Rows(linux, "interfaces").Where(n => Str(n, "name") is { } name
            && !LinuxInternalPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal)));

    private static readonly string[] LinuxInternalPrefixes =
    [
        "docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "podman", "lxc", "tap", "fwpr", "fwln", "fwbr",
        // VPN- und Overlay-Netze (Tailscale 100.64/10 wäre sonst ein Subnetz der Karte)
        "tun", "wg", "tailscale", "zt", "kube-", "cilium", "weave", "vxlan", "ve-",
    ];

    private static void AddMacTo(HashSet<string> set, string? text)
    {
        if (Mac(text) is { } m) set.Add(m);
    }

    /// <summary>
    /// Hypervisor-Host aus einer Ausgabe: mit Ziel, denn eigenständige Proxmox-Server heißen ab Werk alle „pve“. Derselbe Host
    /// aus zwei Ausgaben wird über MAC oder Seriennummer zusammengeführt.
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
        // Nur echte Einzeladressen; 0.0.0.0, Loopback und Link-Local verbinden nichts.
        if (IPAddress.TryParse(text, out var ip) && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.IsIPv6LinkLocal
            && !(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.GetAddressBytes() is [169, 254, ..]))
            c.Ips.Add(ip.ToString());
    }

    private static void AddSerial(Candidate c, string? serial)
    {
        // Platzhalter der Hersteller („To Be Filled By O.E.M.“, „System Serial Number“, „0“, „123456789“) verbinden nichts.
        var s = serial?.Trim();
        if (s is { Length: >= 5 } && !s.Contains(' ', StringComparison.Ordinal) && s.Distinct().Count() > 1 && !PlaceholderSerials.Contains(s))
            c.Serials.Add(s);
    }

    /// <summary>MAC einheitlich „AA:BB:CC:DD:EE:FF“ aus „aa-bb-…“, „aabb.ccdd.eeff“ oder „aa:bb:…“; Null, Broadcast und Multicast nicht.</summary>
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

    /// <summary>Lokal verwaltete MAC (Bit 2 im ersten Byte: Npcap, NLB, Container) oder Präfix eines virtuellen Adapters.</summary>
    internal static bool IsVirtualMac(string mac) =>
        (Convert.ToByte(mac[..2], 16) & 2) != 0 || VirtualOuis.Contains(mac[..8]);

    // ---------- Zusammenführen ----------

    /// <summary>
    /// Kandidaten mit gemeinsamer MAC oder Seriennummer sind ein Gerät (Server mit BMC, Windows-Host, ESXi). Virtuelle MACs
    /// führen nicht zusammen: Der Npcap-Loopback-Adapter hat auf jedem Rechner dieselbe.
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

    /// <summary>Kennung → Gerät; eine Kennung, die zwei Geräte nennen, ist nicht eindeutig und fällt weg.</summary>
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

    // ---------- Nachbarn ----------

    /// <summary>
    /// Nachbar zu Gerät: Chassis-MAC, sonst Verwaltungsadresse; sonst ein nicht gelesenes Gerät (je Chassis-ID/Name einmal).
    /// <c>Created</c> ist der neue Kasten, wenn es diese Kennung noch nicht gab; der Aufrufer entscheidet, ob er ihn übernimmt.
    /// </summary>
    private static (string? Id, MapNode? Created) Resolve(JsonNode n, Dictionary<string, Device> macOwner, Dictionary<string, Device> ipOwner,
        SortedDictionary<string, MapNode> unread)
    {
        // Als MAC nur in MAC-Schreibweise (der Reader schreibt Untertyp 4 so); eine lokale ID aus zwölf Hex-Zeichen, etwa eine
        // Seriennummer, ist keine.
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

    /// <summary>Name ohne Domäne, klein („SEP0011.firma.local“ → „sep0011“); Adressen bleiben ganz.</summary>
    private static string? ShortName(string? name)
    {
        var n = name?.Trim();
        if (string.IsNullOrEmpty(n)) return null;
        return (IPAddress.TryParse(n, out _) ? n : n.Split('.')[0]).ToLowerInvariant();
    }

    /// <summary>
    /// Melden beide Seiten dieselbe Verbindung, bleibt eine (beidseitig). Meldet ein Gerät denselben Nachbarn am selben
    /// Port über LLDP und CDP, bleibt LLDP, auch wenn die Gegenseite schon zugeordnet ist.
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
    /// Wie die Gegenseite einen Port nennt (ifName, ifDescr, ifAlias, LLDP-Beschreibung, ifIndex wie bei Juniper oder die
    /// Port-MAC), ist uneinheitlich. Fehlt eine Seite (Port nicht zuordenbar), entscheidet nur das Gerätepaar.
    /// </summary>
    private static bool SamePort(Dictionary<string, Device> devices, string deviceId, string? actual, string? reported)
    {
        if (actual is null || reported is null) return true;
        if (string.Equals(actual, reported, StringComparison.OrdinalIgnoreCase)) return true;
        var snmp = devices.GetValueOrDefault(deviceId)?.Snmp;
        var reportedMac = Mac(reported);
        return Rows(snmp, "ports").Any(p => string.Equals(Str(p, "name"), actual, StringComparison.OrdinalIgnoreCase)
                                            && (new[] { Str(p, "description"), Str(p, "alias") }.Any(x => string.Equals(x, reported, StringComparison.OrdinalIgnoreCase))
                                                || Num(p, "ifIndex") is { } i && ((int)i).ToString(CultureInfo.InvariantCulture) == reported
                                                || reportedMac is not null && Mac(Str(p, "mac")) == reportedMac));
    }

    /// <summary>Sehen sich zwei Switches gegenseitig in der MAC-Tabelle, ist das eine Verbindung mit beiden Ports.</summary>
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

    // ---------- Hilfen ----------

    private static (string, string) Pair(string a, string b) => string.CompareOrdinal(a, b) < 0 ? (a, b) : (b, a);

    private static Dictionary<int, JsonNode> Ports(JsonObject snmp)
    {
        var result = new Dictionary<int, JsonNode>();
        foreach (var p in Rows(snmp, "ports"))
            if (Num(p, "ifIndex") is { } i) result.TryAdd((int)i, p);
        return result;
    }

    /// <summary>LAG-Mitglied → Aggregation (dort lernt die MAC-Tabelle meist).</summary>
    private static int Aggregate(Dictionary<int, JsonNode> ports, int ifIndex) =>
        Num(ports.GetValueOrDefault(ifIndex), "lag") is { } agg ? (int)agg : ifIndex;

    private static string PortName(Dictionary<string, Device> devices, (string Device, int IfIndex) key) =>
        Str(Rows(devices[key.Device].Snmp, "ports").FirstOrDefault(p => Num(p, "ifIndex") == key.IfIndex), "name")
        ?? $"ifIndex {key.IfIndex}";

    /// <summary>Portnamen natürlich sortieren (Gi1/0/2 vor Gi1/0/10).</summary>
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

/// <summary>Schlüssel der Geräteabschnitte im Dokument, damit die Karte darauf verweisen kann.</summary>
internal static class SectionKeys
{
    public static string Output(CollectorOutput o) => $"{o.Collector}:{o.Target}";
}
