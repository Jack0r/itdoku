using System.Globalization;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.StorageApi;

/// <summary>A storage system that ITDoku reads via its API.</summary>
public sealed record StorageApiPlatform(string Id, string Vendor, string Family, StorageApiKind Api, int DefaultPort)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// Storage APIs only via the project's device list (e.g. "10.0.0.60=netapp-ontap" or "10.0.0.60=netapp-ontap:8443"): user and
/// password are sent with every request (Basic) and never to a device that merely claims to be a storage system. Stricter than
/// the SSH CLI, which after SNMP detection also goes to systems with a known host key.
/// </summary>
public static class StorageApiPlatforms
{
    public const string Ontap = "netapp-ontap";
    public const string PowerStore = "dell-powerstore";
    public const string Unity = "dell-unity";

    /// <summary>HPE 3PAR StoreServ (3PAR OS 3.x): WSAPI v1 on port 8080.</summary>
    public const string Hpe3Par = "hpe-3par";

    /// <summary>HPE Primera, Alletra 9000 and Alletra MP B10000 (block): WSAPI v1 on port 443.</summary>
    public const string HpeAlletra = "hpe-alletra";

    /// <summary>NetApp E-Series and EF-Series from E2800/E5700 (SANtricity OS 11.x, embedded Web Services on port
    /// 8443).</summary>
    public const string NetAppEseries = "netapp-eseries";

    /// <summary>Lenovo ThinkSystem DE (the same SANtricity as NetApp E-Series).</summary>
    public const string LenovoDe = "lenovo-de";

    /// <summary>Synology DiskStation/RackStation from DSM 7 (Web API on port 5001, HTTPS).</summary>
    public const string SynologyDsm = "synology-dsm";

    /// <summary>Attribute "listed as a storage system (API)" with the platform ID; the port is in <see
    /// cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "storageapi.listed";
    public const string PortFingerprint = "storageapi.port";

    public static IReadOnlyList<StorageApiPlatform> All { get; } =
    [
        // Also Lenovo ThinkSystem DM/DG and Fujitsu ETERNUS AX/HX: the same ONTAP, the model names the vendor.
        new(Ontap, "NetApp", "ONTAP", StorageApiKind.Ontap, 443),
        new(PowerStore, "Dell", "PowerStore", StorageApiKind.PowerStore, 443),
        // Unity and Unity XT (Unity OE from 5.0); Unity VSA too.
        new(Unity, "Dell", "Unity", StorageApiKind.Unity, 443),
        // The same WSAPI v1, only the default port differs (3PAR: 8080; Primera, Alletra 9000 and Alletra MP: 443).
        new(Hpe3Par, "HPE", "3PAR StoreServ", StorageApiKind.HpeWsapi, 8080),
        // Not Alletra 5000/6000: those are Nimble systems (SSH CLI, platform hpe-nimble).
        new(HpeAlletra, "HPE", "Alletra 9000 / Alletra MP / Primera", StorageApiKind.HpeWsapi, 443),
        // SANtricity: port 8443 is fixed on the controller; older systems (E2700/E5600) have no embedded Web Services.
        new(NetAppEseries, "NetApp", "E-Series / EF-Series", StorageApiKind.Santricity, 8443),
        new(LenovoDe, "Lenovo", "ThinkSystem DE", StorageApiKind.Santricity, 8443),
        // HTTPS only (5001): the session ID is in the address, and on 5000 DSM often redirects (ITDoku never follows
        // redirects).
        new(SynologyDsm, "Synology", "DSM", StorageApiKind.Synology, 5001),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Platform for a list entry such as "netapp-ontap" or "netapp-ontap:8443" (without port check, see <see
    /// cref="Parse"/>).</summary>
    public static StorageApiPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', 2)[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Platform and port from "platform[:port]"; null if it is not a storage API or the port is invalid.</summary>
    public static (StorageApiPlatform Platform, int Port)? Parse(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var parts = entry!.Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port)
            : null;
    }

    /// <summary>Listed storage system (API) of a target with port.</summary>
    public static (StorageApiPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }
}
