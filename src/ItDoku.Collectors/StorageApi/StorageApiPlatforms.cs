using System.Globalization;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.StorageApi;

/// <summary>Ein Speichersystem, das ITDoku über seine API liest.</summary>
public sealed record StorageApiPlatform(string Id, string Vendor, string Family, StorageApiKind Api, int DefaultPort)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// Speicher-APIs nur über die Geräteliste des Projekts (z. B. „10.0.0.60=netapp-ontap“ oder „10.0.0.60=netapp-ontap:8443“):
/// Benutzer und Kennwort gehen bei jeder Anfrage mit (Basic) und nie an ein Gerät, das sich nur als Speichersystem ausgibt.
/// Strenger als die SSH-CLI, die nach SNMP-Erkennung auch an Systeme mit bekanntem Host-Schlüssel geht.
/// </summary>
public static class StorageApiPlatforms
{
    public const string Ontap = "netapp-ontap";
    public const string PowerStore = "dell-powerstore";
    public const string Unity = "dell-unity";

    /// <summary>HPE 3PAR StoreServ (3PAR OS 3.x): WSAPI v1 an Port 8080.</summary>
    public const string Hpe3Par = "hpe-3par";

    /// <summary>HPE Primera, Alletra 9000 und Alletra MP B10000 (Block): WSAPI v1 an Port 443.</summary>
    public const string HpeAlletra = "hpe-alletra";

    /// <summary>NetApp E-Series und EF-Series ab E2800/E5700 (SANtricity OS 11.x, eingebettete Web Services an Port 8443).</summary>
    public const string NetAppEseries = "netapp-eseries";

    /// <summary>Lenovo ThinkSystem DE (dasselbe SANtricity wie NetApp E-Series).</summary>
    public const string LenovoDe = "lenovo-de";

    /// <summary>Synology DiskStation/RackStation ab DSM 7 (Web API an Port 5001, HTTPS).</summary>
    public const string SynologyDsm = "synology-dsm";

    /// <summary>Merkmal „als Speichersystem (API) eingetragen“ mit der Plattform-ID; der Port steht in <see cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "storageapi.listed";
    public const string PortFingerprint = "storageapi.port";

    public static IReadOnlyList<StorageApiPlatform> All { get; } =
    [
        // Auch Lenovo ThinkSystem DM/DG und Fujitsu ETERNUS AX/HX: dasselbe ONTAP, das Modell nennt den Hersteller.
        new(Ontap, "NetApp", "ONTAP", StorageApiKind.Ontap, 443),
        new(PowerStore, "Dell", "PowerStore", StorageApiKind.PowerStore, 443),
        // Unity und Unity XT (Unity OE ab 5.0); Unity VSA ebenso.
        new(Unity, "Dell", "Unity", StorageApiKind.Unity, 443),
        // Dieselbe WSAPI v1, nur der Standard-Port unterscheidet sich (3PAR: 8080; Primera, Alletra 9000 und Alletra MP: 443).
        new(Hpe3Par, "HPE", "3PAR StoreServ", StorageApiKind.HpeWsapi, 8080),
        // Nicht Alletra 5000/6000: Das sind Nimble-Systeme (SSH-CLI, Plattform hpe-nimble).
        new(HpeAlletra, "HPE", "Alletra 9000 / Alletra MP / Primera", StorageApiKind.HpeWsapi, 443),
        // SANtricity: Port 8443 ist auf dem Controller fest; ältere Systeme (E2700/E5600) haben keine eingebetteten Web Services.
        new(NetAppEseries, "NetApp", "E-Series / EF-Series", StorageApiKind.Santricity, 8443),
        new(LenovoDe, "Lenovo", "ThinkSystem DE", StorageApiKind.Santricity, 8443),
        // Nur HTTPS (5001): Die Sitzungs-ID steht in der Adresse, und an 5000 leitet DSM oft weiter (Weiterleitungen folgt ITDoku nie).
        new(SynologyDsm, "Synology", "DSM", StorageApiKind.Synology, 5001),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Plattform zu einem Listeneintrag wie „netapp-ontap“ oder „netapp-ontap:8443“ (ohne Port-Prüfung, siehe <see cref="Parse"/>).</summary>
    public static StorageApiPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', 2)[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Plattform und Port aus „plattform[:port]“; null, wenn keine Speicher-API oder der Port ungültig ist.</summary>
    public static (StorageApiPlatform Platform, int Port)? Parse(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var parts = entry!.Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port)
            : null;
    }

    /// <summary>Eingetragenes Speichersystem (API) eines Ziels mit Port.</summary>
    public static (StorageApiPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }
}
