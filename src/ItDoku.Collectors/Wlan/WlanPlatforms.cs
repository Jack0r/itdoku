using System.Globalization;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Wlan;

/// <summary>A WLAN controller that ITDoku reads via its API.</summary>
/// <param name="ControllerIdInListing">Whether the entry may carry a controller ID (Omada: "omada@&lt;Omada-ID&gt;").</param>
public sealed record WlanPlatform(string Id, string Vendor, string Family, WlanApiKind Api, int DefaultPort, IReadOnlySet<CredentialKind> CredentialKinds,
    bool ControllerIdInListing = false)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// WLAN controllers only via the project's device list (e.g. "10.0.0.5=unifi" or "10.0.0.5=unifi:8443"): keys and passwords
/// never go to a device that merely claims to be a controller. Unlike with network devices and firewalls, the entry does not
/// change the kind of the target: a self-hosted controller often runs on a Windows or Linux server, which continues to be read
/// as before.
/// </summary>
public static class WlanPlatforms
{
    public const string UniFi = "unifi";
    public const string Omada = "omada";
    public const string ArubaOs8 = "aruba-os8";
    public const string ArubaInstant = "aruba-instant";
    public const string Cisco9800 = "cisco-9800";

    /// <summary>Attribute "listed as WLAN controller" with the platform ID; the port is in <see
    /// cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "wlan.listed";
    public const string PortFingerprint = "wlan.port";
    /// <summary>Listed controller ID (Omada ID), in case the controller does not state it without a logon.</summary>
    public const string ControllerIdFingerprint = "wlan.controllerId";

    public static IReadOnlyList<WlanPlatform> All => AllByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<WlanPlatform>> AllByLanguage = new(() => [
        // UniFi OS (Cloud Key, Dream Machine, Cloud Gateway) on 443; a self-hosted controller usually on 8443 (unifi:8443).
        new(UniFi, "Ubiquiti", "UniFi Network", WlanApiKind.UniFi, 443,
            new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword }),
        // Software controller on 8043 (as in the vendor's examples too), hardware controllers (OC200/OC300) usually 443
        // (omada:443). Only the platform's key: API key or "client ID:secret", never user and password, so that UniFi
        // passwords and Omada secrets never end up with the respective other vendor.
        new(Omada, "TP-Link", "Omada", WlanApiKind.Omada, 8043, new HashSet<CredentialKind> { CredentialKind.ApiKey }, ControllerIdInListing: true),
        // Aruba: REST API on 4343, user and password only. AOS 8 to the Mobility Conductor or controller, Instant to the IPv4
        // address of the virtual controller (conductor AP; the API has to be enabled there with "allow-rest-api").
        new(ArubaOs8, "HPE Aruba", "Mobility Controller (AOS 8)", WlanApiKind.ArubaOs8, 4343, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
        new(ArubaInstant, "HPE Aruba", Tr("Instant (virtual controller)"), WlanApiKind.ArubaInstant, 4343, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
        // Catalyst 9800: RESTCONF on 443 (the controller's HTTPS server), user and password only (Basic with every request).
        new(Cisco9800, "Cisco", "Catalyst 9800 (RESTCONF)", WlanApiKind.CiscoRestconf, 443, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
    ]);

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Platforms that accept an API key.</summary>
    public static IReadOnlyList<WlanPlatform> KeyPlatforms => [.. All.Where(p => p.CredentialKinds.Contains(CredentialKind.ApiKey))];

    /// <summary>Platform of an API key profile with the purpose "WLAN controllers only" (platform ID in the user
    /// field).</summary>
    public static WlanPlatform? KeyPlatform(CredentialProfile profile) =>
        profile is { Kind: CredentialKind.ApiKey, Purpose: CredentialPurpose.Wlan }
            ? KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, profile.UserName?.Trim(), StringComparison.OrdinalIgnoreCase))
            : null;

    /// <summary>Platform for a list entry such as "unifi", "unifi:8443" or "omada@…" (without further checks, see <see
    /// cref="Parse"/>).</summary>
    public static WlanPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', '@')[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Platform and port from "platform[:port][@id]"; null if not a controller or port or ID are invalid.</summary>
    public static (WlanPlatform Platform, int Port)? Parse(string? entry) => ParseFull(entry) is { } p ? (p.Platform, p.Port) : null;

    /// <summary>Controller ID from "platform[:port]@id" (Omada only), otherwise null.</summary>
    public static string? ControllerId(string? entry) => ParseFull(entry)?.ControllerId;

    private static (WlanPlatform Platform, int Port, string? ControllerId)? ParseFull(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var at = entry!.Split('@', 2);
        string? id = null;
        if (at.Length == 2)
        {
            id = at[1].Trim();
            if (!platform.ControllerIdInListing || !WlanApiPolicy.IsOmadaId(id)) return null;
        }
        var parts = at[0].Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort, id);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port, id)
            : null;
    }

    /// <summary>Listed controller ID of a target (Omada ID) or null.</summary>
    public static string? ListedControllerId(Target target) => target.Fingerprint(ControllerIdFingerprint);

    /// <summary>Listed controller of a target with port.</summary>
    public static (WlanPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }
}
