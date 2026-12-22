using System.Net;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>
/// A device of a run with everything by which it can be recognized again, and its version details. Several sources
/// (device from discovery, Windows via CIM, the same server via its BMC) are merged into one device.
/// </summary>
internal sealed class Device
{
    public SortedSet<string> Addresses { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>
    /// Targets (address or name as in targets.json) the parts come from, including loopback: merges the discovery target and own
    /// queries within a run. Never used for recognizing across runs (127.0.0.1 is the same everywhere).
    /// </summary>
    public SortedSet<string> Origins { get; } = new(StringComparer.OrdinalIgnoreCase);
    public SortedSet<string> Serials { get; } = new(StringComparer.OrdinalIgnoreCase);
    public SortedSet<string> Macs { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Names for recognizing: reported by the device itself or from DNS/NetBIOS, never model names or
    /// addresses.</summary>
    public SortedSet<string> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Attribute → source (collector) → values. Only sources read in both runs are compared.</summary>
    public SortedDictionary<string, SortedDictionary<string, SortedSet<string>>> Attributes { get; } = new(StringComparer.Ordinal);
    /// <summary>Queries that reported this device ("collector|target").</summary>
    public SortedSet<string> Reporters { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Queries that read their list (hosts, servers, nodes) completely; only then is a missing entry "no longer
    /// found".</summary>
    public SortedSet<string> CompleteReporters { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Display name (lower rank = more reliable, see <see cref="DeviceFacts"/>).</summary>
    public (int Rank, string Name)? Title { get; set; }
    /// <summary>Address of the source with the best name; address changes are measured against this only (an additional BMC is
    /// not a change).</summary>
    public (int Rank, string Address)? Primary { get; set; }
    public string? Kind { get; set; }
    /// <summary>At least one query has delivered data.</summary>
    public bool Read { get; set; }
    /// <summary>Found, but not read: first message of the queries.</summary>
    public string? Problem { get; set; }

    public string DisplayName => Title?.Name ?? Names.FirstOrDefault() ?? Addresses.Order(AddressSort.Comparer).FirstOrDefault() ?? Tr("Device");

    public string AddressText => string.Join(", ", Addresses.Order(AddressSort.Comparer));

    public void Attribute(string name, string source, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        if (!Attributes.TryGetValue(name, out var bySource)) Attributes[name] = bySource = new(StringComparer.Ordinal);
        if (!bySource.TryGetValue(source, out var set)) bySource[source] = set = new(StringComparer.Ordinal);
        set.Add(value.Trim());
    }

    /// <param name="match">false: display only (e.g. model "Contoso QA Server", which many devices share).</param>
    public void Name(string? name, int rank, bool match = true)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        var n = name.Trim().TrimEnd('.');
        if (DeviceFacts.IsAddress(n)) return;
        if (match && !DeviceFacts.IsGenericName(n)) Names.Add(n);
        if (Title is null || rank < Title.Value.Rank) Title = (rank, n);
    }

    public void Merge(Device other)
    {
        Addresses.UnionWith(other.Addresses);
        Origins.UnionWith(other.Origins);
        Serials.UnionWith(other.Serials);
        Macs.UnionWith(other.Macs);
        Names.UnionWith(other.Names);
        Reporters.UnionWith(other.Reporters);
        CompleteReporters.UnionWith(other.CompleteReporters);
        foreach (var (attr, bySource) in other.Attributes)
            foreach (var (source, values) in bySource)
                foreach (var value in values) Attribute(attr, source, value);
        if (other.Title is { } t && (Title is null || t.Rank < Title.Value.Rank)) Title = t;
        if (other.Primary is { } p && (Primary is null || p.Rank < Primary.Value.Rank)) Primary = p;
        Kind ??= other.Kind;
        Read |= other.Read;
        Problem ??= other.Problem;
    }
}

/// <summary>
/// Builds the device list of a run from targets.json and the raw data. Name ranks: 1 operating system, 2 device via its
/// API/CLI, 3 host in a list (vCenter, Proxmox, Redfish), 4 SNMP sysName, 5 DNS name of the query, 6 model (display only),
/// 9 name from discovery.
/// </summary>
internal static class DeviceFacts
{
    internal const int DeviceReportedRank = 4;

    /// <summary>Placeholders that vendors enter instead of a serial number; they would merge unrelated devices.</summary>
    private static readonly string[] PlaceholderSerials =
    [
        "to be filled", "o.e.m", "default string", "system serial number", "chassis serial number", "not specified", "not available",
        "not applicable", "none", "n/a", "0123456789", "123456789", "unknown", "invalid", "serial", "empty",
    ];

    /// <summary>Factory defaults instead of a real name; as an attribute they would merge unrelated devices.</summary>
    private static readonly HashSet<string> GenericNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost", "localhost.localdomain", "switch", "router", "system", "server", "default", "firewall", "ap", "unknown", "none",
    };

    internal static bool UsableSerial(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial)) return false;
        var s = serial.Trim();
        if (s.Length < 4 || s.Distinct().Count() == 1) return false;
        return !PlaceholderSerials.Any(p => s.Contains(p, StringComparison.OrdinalIgnoreCase));
    }

    internal static bool IsGenericName(string name) => GenericNames.Contains(name);

    internal static bool IsAddress(string text) => IPAddress.TryParse(text, out _);

    /// <summary>Loopback and link-local addresses occur identically on many devices (Proxmox often reports 127.0.1.1).</summary>
    internal static bool UsableAddress(string? address)
    {
        if (string.IsNullOrWhiteSpace(address)) return false;
        if (!IPAddress.TryParse(address, out var ip)) return true;
        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal) return false;
        var b = ip.GetAddressBytes();
        return !(b.Length == 4 && b[0] == 169 && b[1] == 254);
    }

    /// <summary>MAC only as 12 hex characters (the devices' notations differ).</summary>
    internal static string? NormalizeMac(string? mac)
    {
        if (mac is null) return null;
        var hex = new string(mac.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
        return hex.Length == 12 && hex != "000000000000" && hex != "FFFFFFFFFFFF" ? hex : null;
    }

    public static List<Device> Build(IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var parts = new List<Device>();
        foreach (var t in targets)
        {
            var d = new Device { Kind = TargetFacts.KindLabel(t.Kind) };
            if (UsableAddress(t.Address)) d.Addresses.Add(t.Address);
            if (!string.IsNullOrWhiteSpace(t.Address)) d.Origins.Add(t.Address);
            d.Name(t.HostName, 9);
            d.Name(t.Fingerprint(TargetFacts.NetBiosName), 9);
            if (NormalizeMac(TargetFacts.MacOf(t)) is { } mac) d.Macs.Add(mac);
            // Deselected: found, but deliberately not read. In the comparison "not comparable", never "removed".
            if (t.Excluded) d.Problem = Tr("deselected in the wizard");
            parts.Add(d);
        }
        foreach (var o in outputs) parts.AddRange(FromOutput(o));
        return Merge(parts);
    }

    /// <summary>
    /// Has a query delivered its data? Failed queries can leave behind a half-filled node. Only an
    /// object counts: an array or value at this place (damaged raw data) counts as not read, instead of letting the document
    /// edits and
    /// thereby the whole document fail.
    /// </summary>
    private static bool Delivered(CollectorOutput o) =>
        o.Status is CollectStatus.Ok or CollectStatus.Partial
        && (o.Collector switch
        {
            "windows" => o.Data["os"] is JsonObject,
            "activedirectory" => o.Data["dc"] is JsonObject,
            _ => o.Data[o.Collector] is JsonObject,
        });

    /// <summary>List complete: query without errors and warnings, list present and not truncated.</summary>
    private static bool Complete(CollectorOutput o, JsonNode? node, string list) =>
        o.Status == CollectStatus.Ok && Field(node, list) is JsonArray && Bool(node, "truncated") != true;

    /// <summary>Devices of a query; queries that were not read deliver a device with address and message.</summary>
    private static IEnumerable<Device> FromOutput(CollectorOutput o)
    {
        var reporter = $"{o.Collector}|{o.Target}";
        Device Own(bool read = true)
        {
            var d = new Device { Read = read };
            if (UsableAddress(o.Target)) d.Addresses.Add(o.Target);
            if (!string.IsNullOrWhiteSpace(o.Target)) d.Origins.Add(o.Target);
            d.Reporters.Add(reporter);
            return d;
        }
        Device Inner(JsonNode? node, string list)
        {
            var d = new Device { Read = true };
            d.Reporters.Add(reporter);
            if (Complete(o, node, list)) d.CompleteReporters.Add(reporter);
            return d;
        }
        // Rank 1–5 with the address of this query: decisive for address changes.
        void Primary(Device d, int rank)
        {
            if (UsableAddress(o.Target)) d.Primary = (rank, o.Target);
        }

        // "Covered": another job documents the device (e.g. ESXi via vCenter); it counts as read, details come from there.
        if (o.Status == CollectStatus.Covered)
        {
            yield return Own();
            yield break;
        }
        // Unreadable raw file: its "target" is only the folder name, not a device; the device itself is in targets.json.
        if (o.Errors.Any(e => e.StartsWith(RunStore.UnreadableRaw, StringComparison.Ordinal))) yield break;
        if (!Delivered(o))
        {
            var failed = Own(read: false);
            failed.Problem = FactGroups.Reason(o);
            yield return failed;
            yield break;
        }

        var data = o.Data;
        var node = data[o.Collector];
        var c = o.Collector;
        switch (c)
        {
            case "windows":
            {
                var d = Own();
                var os = data["os"];
                var cs = data["computerSystem"];
                var bios = data["bios"];
                d.Name(Str(cs, "DNSHostName") ?? Str(cs, "Name"), 1);
                d.Name(o.HostName, 5);
                Primary(d, 1);
                d.Attribute(Tr("Operating system"), c, Str(os, "Caption"));
                d.Attribute("Build", c, Str(os, "BuildNumber"));
                d.Attribute("BIOS", c, Str(bios, "SMBIOSBIOSVersion"));
                d.Attribute(Tr("Model"), c, $"{Str(cs, "Manufacturer")} {Str(cs, "Model")}".Trim());
                if (UsableSerial(Str(bios, "SerialNumber"))) d.Serials.Add(Str(bios, "SerialNumber")!.Trim());
                yield return d;
                break;
            }
            case "redfish":
            {
                var systems = Rows(node, "systems").ToList();
                var bmcFirmware = Str(Rows(node, "managers").FirstOrDefault(), "firmwareVersion");
                // A BMC with several servers (blade enclosure): each server is its own device, the BMC itself only with
                // firmware.
                if (systems.Count != 1)
                {
                    var bmc = Own();
                    bmc.Name(o.HostName, 5);
                    Primary(bmc, 5);
                    bmc.Attribute(Tr("BMC firmware"), c, bmcFirmware);
                    yield return bmc;
                }
                foreach (var sys in systems)
                {
                    var d = Inner(node, "systems");
                    if (systems.Count == 1)
                    {
                        if (UsableAddress(o.Target)) d.Addresses.Add(o.Target);
                        if (!string.IsNullOrWhiteSpace(o.Target)) d.Origins.Add(o.Target);
                        d.Attribute(Tr("BMC firmware"), c, bmcFirmware);
                    }
                    d.Name(Str(sys, "hostName"), 3);
                    d.Name(DocumentBuilder.SystemTitle(sys), 6, match: false);
                    d.Attribute(Tr("Model"), c, DocumentBuilder.SystemTitle(sys));
                    d.Attribute("BIOS", c, Str(sys, "biosVersion"));
                    foreach (var serial in new[] { Str(sys, "serviceTag"), Str(sys, "serialNumber") })
                        if (UsableSerial(serial)) d.Serials.Add(serial!.Trim());
                    yield return d;
                }
                break;
            }
            case "linux":
            {
                var d = Own();
                d.Name(Str(Field(node, "host"), "fqdn") ?? Str(Field(node, "host"), "hostname"), 1);
                d.Name(o.HostName, 5);
                Primary(d, 1);
                d.Attribute("Distribution", c, Str(Field(node, "os"), "name"));
                d.Attribute("Kernel", c, Str(Field(node, "os"), "kernel"));
                if (UsableSerial(Str(Field(node, "hardware"), "serial"))) d.Serials.Add(Str(Field(node, "hardware"), "serial")!.Trim());
                yield return d;
                break;
            }
            case "netcli" or "firewall" or "wlan" or "storagecli" or "storageapi":
            {
                var sys = Field(node, "system");
                var d = Own();
                d.Name(Str(sys, "hostname") ?? Str(sys, "name"), 2);
                d.Name(o.HostName, 5);
                Primary(d, 2);
                d.Attribute(Tr("Model"), c, Str(sys, "model"));
                d.Attribute(c is "storagecli" or "storageapi" ? "Firmware" : "Software", c, Str(sys, "version") ?? Str(sys, "firmware"));
                if (UsableSerial(Str(sys, "serial"))) d.Serials.Add(Str(sys, "serial")!.Trim());
                if (NormalizeMac(Str(sys, "baseMac")) is { } mac) d.Macs.Add(mac);
                yield return d;
                break;
            }
            case "snmp":
            {
                var profile = Field(node, "profile");
                var ups = Field(node, "ups");
                var chassis = Rows(node, "entities").Where(e => Str(e, "class") == "chassis").ToList();
                var first = chassis.FirstOrDefault();
                var d = Own();
                d.Name(Str(Field(node, "system"), "name"), 4);
                d.Name(o.HostName, 5);
                Primary(d, 4);
                d.Attribute(Tr("Model"), c, Str(ups, "model") ?? Str(profile, "model") ?? Str(first, "model"));
                d.Attribute(ups is null ? "Software" : "Firmware", c, Str(ups, "firmware") ?? Str(profile, "firmware") ?? Str(first, "software") ?? Str(first, "firmware"));
                foreach (var serial in new[] { Str(ups, "serial"), Str(profile, "serial") }.Concat(chassis.Select(x => Str(x, "serial"))))
                    if (UsableSerial(serial)) d.Serials.Add(serial!.Trim());
                yield return d;
                break;
            }
            case "vsphere":
            {
                var d = Own();
                var about = Field(node, "about");
                d.Name(o.HostName, 5);
                Primary(d, 5);
                d.Attribute(Str(about, "apiType") == "HostAgent" ? Tr("ESXi version") : Tr("vCenter version"), c, VersionBuild(about));
                yield return d;
                // Hosts of a vCenter: separate devices, recognized by serial number or name (if the name is an IP, by the
                // address).
                foreach (var h in Rows(node, "hosts"))
                {
                    var host = Inner(node, "hosts");
                    host.Kind = "Hypervisor";
                    if (Str(h, "name") is { } name && IsAddress(name) && UsableAddress(name)) host.Addresses.Add(name);
                    host.Name(Str(h, "name"), 3);
                    host.Attribute(Tr("ESXi version"), c, VersionBuild(h));
                    host.Attribute(Tr("Model"), c, $"{Str(h, "vendor")} {Str(h, "model")}".Trim());
                    var serial = Str(h, "serviceTag") ?? Str(h, "serialNumber");
                    if (UsableSerial(serial)) host.Serials.Add(serial!.Trim());
                    yield return host;
                }
                break;
            }
            case "proxmox":
            {
                var d = Own();
                d.Name(o.HostName, 5);
                Primary(d, 5);
                d.Attribute(Tr("Proxmox version"), c, Str(Field(node, "about"), "version"));
                yield return d;
                foreach (var n in Rows(node, "nodes"))
                {
                    var pve = Inner(node, "nodes");
                    pve.Kind = "Hypervisor";
                    if (UsableAddress(Str(n, "ip"))) pve.Addresses.Add(Str(n, "ip")!);
                    pve.Name(Str(n, "name"), 3);
                    pve.Attribute(Tr("Proxmox version"), c, Str(n, "pveVersion"));
                    pve.Attribute("Kernel", c, Str(n, "kernel"));
                    yield return pve;
                }
                break;
            }
            default:
                // Other areas (AD, Veeam, RVTools …): the device counts as read, versions come from its other queries.
                yield return Own();
                break;
        }
    }

    private static string? VersionBuild(JsonNode? node) =>
        Str(node, "version") is { } v ? (Str(node, "build") is { } b ? $"{v} (Build {b})" : v) : null;

    /// <summary>
    /// Merges parts that have the same address, MAC, serial number or the same full name (with domain).
    /// A shared serial number does not merge if both parts report different names of their own (cloned VMs).
    /// </summary>
    private static List<Device> Merge(List<Device> parts)
    {
        // Union-find iteratively and by size: no deep recursion even with many parts.
        var parent = Enumerable.Range(0, parts.Count).ToArray();
        var size = Enumerable.Repeat(1, parts.Count).ToArray();
        var strongNames = parts.Select(p => p.Title is { Rank: <= 2 } t ? new HashSet<string>([t.Name], StringComparer.OrdinalIgnoreCase) : []).ToArray();
        int Find(int i)
        {
            var root = i;
            while (parent[root] != root) root = parent[root];
            while (parent[i] != root) (parent[i], i) = (root, parent[i]);
            return root;
        }
        void Union(int a, int b, bool checkNames)
        {
            a = Find(a);
            b = Find(b);
            if (a == b) return;
            if (checkNames && strongNames[a].Count > 0 && strongNames[b].Count > 0
                && !strongNames[a].Any(x => strongNames[b].Any(y => DocumentBuilder.SameHostName(x, y))))
                return;
            if (size[a] < size[b]) (a, b) = (b, a);
            parent[b] = a;
            size[a] += size[b];
            strongNames[a].UnionWith(strongNames[b]);
        }
        void ByKey(Func<Device, IEnumerable<string>> keys, bool checkNames = false)
        {
            var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < parts.Count; i++)
                foreach (var k in keys(parts[i]))
                    if (seen.TryGetValue(k, out var j)) Union(i, j, checkNames);
                    else seen[k] = i;
        }
        ByKey(d => d.Origins);
        ByKey(d => d.Addresses);
        ByKey(d => d.Macs);
        ByKey(d => d.Names.Where(n => n.Contains('.')));
        ByKey(d => d.Serials, checkNames: true);

        return parts.Select((d, i) => (d, root: Find(i))).GroupBy(x => x.root).Select(g =>
        {
            var merged = new Device();
            foreach (var (d, _) in g) merged.Merge(d);
            if (merged.Read) merged.Problem = null;
            return merged;
        }).ToList();
    }

    /// <summary>Is an address within the search range of a run (ranges minus exclusions)? null: search range unknown.</summary>
    internal static bool? InScope(string address, RunSide side)
    {
        if (side.Ranges is null) return null;
        bool Hit(IEnumerable<string>? entries) => (entries ?? []).Any(e =>
            string.Equals(e.Trim(), address, StringComparison.OrdinalIgnoreCase)
            || (IPAddress.TryParse(address, out var ip) && IpRange.TryParse(e, out var r) && r!.Contains(ip)));
        return Hit(side.Ranges) && !Hit(side.Exclusions);
    }
}
