using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageApi;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Wlan;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// The project's "address=platform" list: one list for network devices, storage systems (SSH CLI or API, the API optionally
/// with port: "10.0.0.60=netapp-ontap:8443"), firewalls (API, likewise with port: "10.0.0.1=fortigate:8443") and Wi-Fi
/// controllers (API, likewise with port); the platform decides which collector reads the device.
/// </summary>
public static class DeviceList
{
    /// <summary>All platform short names (hints in the wizard and on the command line).</summary>
    public static IReadOnlyList<string> Ids => [.. NetPlatforms.Ids, .. StoragePlatforms.Ids, .. StorageApiPlatforms.Ids, .. FirewallPlatforms.Ids, .. WlanPlatforms.Ids];

    /// <summary>
    /// Command-line option under which a platform is entered, and its kind for error messages; null for an unknown platform
    /// (reported by <see cref="EntryProblem"/>). Storage via SSH CLI and API share --storage-device.
    /// </summary>
    public static (string Option, string What)? CliOption(string? platform) =>
        FirewallPlatforms.Find(platform) is not null ? ("firewall-device", Tr("a firewall"))
        : WlanPlatforms.Find(platform) is not null ? ("wlan-device", Tr("a WLAN controller"))
        : StoragePlatforms.Find(platform) is not null || StorageApiPlatforms.Find(platform) is not null ? ("storage-device", Tr("a storage system"))
        : NetPlatforms.Find(platform) is not null ? ("network-device", Tr("a network device"))
        : null;

    /// <summary>
    /// Applies the list to the targets: listed addresses count as a device of this platform; if one is missing from discovery,
    /// it is added as a target (the target range check on connecting still applies).
    /// </summary>
    /// <param name="deselected">Addresses the technician deselected in the wizard: a list entry does not bring them
    /// back.</param>
    /// <remarks>Does not change the passed targets (listed ones are copied): otherwise they would stay "listed" for the next
    /// run of the same session after an entry is removed.</remarks>
    public static IReadOnlyList<Target> Apply(IReadOnlyList<Target> targets, IReadOnlyList<NetworkDeviceEntry> entries,
        IReadOnlyCollection<string>? deselected = null)
    {
        if (entries.Count == 0) return targets;
        var list = targets.ToList();
        foreach (var entry in entries)
        {
            if (WlanPlatforms.Parse(entry.Platform) is { } wlan)
            {
                ApplyWlan(list, entry.Address.Trim(), wlan.Platform, wlan.Port, WlanPlatforms.ControllerId(entry.Platform), deselected);
                continue;
            }
            var firewall = FirewallPlatforms.Parse(entry.Platform);
            var storageApi = StorageApiPlatforms.Parse(entry.Platform);
            var (fingerprint, id, kind) = NetPlatforms.Find(entry.Platform) is { } net
                ? (NetPlatforms.ListedFingerprint, net.Id, TargetKind.NetworkDevice)
                : StoragePlatforms.Find(entry.Platform) is { } storage
                    ? (StoragePlatforms.ListedFingerprint, storage.Id, TargetKind.Storage)
                    : storageApi is { } s
                        ? (StorageApiPlatforms.ListedFingerprint, s.Platform.Id, TargetKind.Storage)
                        : firewall is { } f
                            ? (FirewallPlatforms.ListedFingerprint, f.Platform.Id, TargetKind.NetworkDevice)
                            : throw new ArgumentException(Tr($"Unknown platform \"{entry.Platform}\" for {entry.Address}"));
            var address = entry.Address.Trim();
            if (deselected?.Any(d => SameAddress(d, address)) == true) continue;
            var index = list.FindIndex(t => SameAddress(t.Address, address));
            var target = index < 0 ? new Target { Address = address } : Copy(list[index]);
            target.Fingerprints.Remove(NetPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(StoragePlatforms.ListedFingerprint);
            target.Fingerprints.Remove(FirewallPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(FirewallPlatforms.PortFingerprint);
            target.Fingerprints.Remove(StorageApiPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(StorageApiPlatforms.PortFingerprint);
            target.Fingerprints[fingerprint] = id;
            if (firewall is { } listed) target.Fingerprints[FirewallPlatforms.PortFingerprint] = listed.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (storageApi is { } api) target.Fingerprints[StorageApiPlatforms.PortFingerprint] = api.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            target.Kind = kind;
            if (index < 0) list.Add(target);
            else list[index] = target;
        }
        return list;
    }

    /// <summary>
    /// Wi-Fi controller: only the fact (with port) is added, kind and other entries of the target stay. A controller on a
    /// Windows or Linux server is thus still read as a server, and a network device with a controller (Cisco 9800) remains a
    /// network device.
    /// </summary>
    private static void ApplyWlan(List<Target> list, string address, WlanPlatform platform, int port, string? controllerId, IReadOnlyCollection<string>? deselected)
    {
        if (deselected?.Any(d => SameAddress(d, address)) == true) return;
        var index = list.FindIndex(t => SameAddress(t.Address, address));
        var target = index < 0 ? new Target { Address = address } : Copy(list[index]);
        target.Fingerprints[WlanPlatforms.ListedFingerprint] = platform.Id;
        target.Fingerprints[WlanPlatforms.PortFingerprint] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (controllerId is null) target.Fingerprints.Remove(WlanPlatforms.ControllerIdFingerprint);
        else target.Fingerprints[WlanPlatforms.ControllerIdFingerprint] = controllerId;
        if (index < 0) list.Add(target);
        else list[index] = target;
    }

    /// <summary>Same address (whitespace and upper/lower case ignored), as everywhere with lists and SNMP identifiers.</summary>
    public static bool SameAddress(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    internal static Target Copy(Target t) => new()
    {
        Address = t.Address, HostName = t.HostName, Kind = t.Kind, Excluded = t.Excluded,
        OpenPorts = new SortedSet<int>(t.OpenPorts),
        Fingerprints = new SortedDictionary<string, string>(t.Fingerprints, StringComparer.OrdinalIgnoreCase),
    };

    /// <summary>Check of an "address=platform" list line (wizard, command line): error text or null.</summary>
    public static string? EntryProblem(string address, string platform)
    {
        if (string.IsNullOrWhiteSpace(address) || address.Trim().Contains(' ', StringComparison.Ordinal))
            return Tr("The device address is missing or contains spaces.");
        // Only IP address or host name: "10.0.0.1@host" or "host/path" would yield a different host in an address.
        if (Uri.CheckHostName(address.Trim()) == UriHostNameType.Unknown)
            return Tr($"\"{address.Trim()}\" is neither an IP address nor a host name.");
        if (string.IsNullOrWhiteSpace(platform))
            return Tr($"Entry \"{address.Trim()}\": format is address=platform, e.g. 10.0.0.2=cisco-ios.");
        if (FirewallPlatforms.Find(platform) is not null)
            return FirewallPlatforms.Parse(platform) is null ? Tr($"Entry \"{address.Trim()}={platform}\": the port must be a number "
                                                                  + $"from 1 to 65535.") : null;
        if (StorageApiPlatforms.Find(platform) is not null)
            return StorageApiPlatforms.Parse(platform) is null ? Tr($"Entry \"{address.Trim()}={platform}\": the port must be a "
                                                                    + $"number from 1 to 65535.") : null;
        if (WlanPlatforms.Find(platform) is not null)
            return WlanPlatforms.Parse(platform) is not null ? null
                : platform.Contains('@', StringComparison.Ordinal)
                    ? Tr($"Entry \"{address.Trim()}={platform}\": a controller ID exists only for Omada (omada@<Omada ID>, letters "
                         + $"and digits only).")
                    : Tr($"Entry \"{address.Trim()}={platform}\": the port must be a number from 1 to 65535.");
        if (platform.Contains(':', StringComparison.Ordinal))
            return Tr($"Entry \"{address.Trim()}={platform}\": a port exists only for firewalls, WLAN controllers and storage APIs "
                      + $"(e.g. 10.0.0.1=fortigate:8443).");
        if (NetPlatforms.Find(platform) is null && StoragePlatforms.Find(platform) is null)
            return Tr($"Unknown platform \"{platform}\"; possible: {string.Join(", ", Ids)}.");
        return null;
    }
}
