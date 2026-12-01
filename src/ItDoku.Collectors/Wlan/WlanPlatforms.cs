using System.Globalization;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Wlan;

/// <summary>Ein WLAN-Controller, den ITDoku über seine API liest.</summary>
/// <param name="ControllerIdInListing">Ob der Eintrag eine Controller-Kennung tragen darf (Omada: „omada@&lt;Omada-ID&gt;“).</param>
public sealed record WlanPlatform(string Id, string Vendor, string Family, WlanApiKind Api, int DefaultPort, IReadOnlySet<CredentialKind> CredentialKinds,
    bool ControllerIdInListing = false)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// WLAN-Controller nur über die Geräteliste des Projekts (z. B. „10.0.0.5=unifi“ oder „10.0.0.5=unifi:8443“): Schlüssel und
/// Kennwort gehen nie an ein Gerät, das sich nur als Controller ausgibt. Anders als bei Netzwerkgeräten und Firewalls ändert der
/// Eintrag die Art des Ziels nicht: Ein selbst betriebener Controller läuft oft auf einem Windows- oder Linux-Server, der
/// weiter wie bisher gelesen wird.
/// </summary>
public static class WlanPlatforms
{
    public const string UniFi = "unifi";
    public const string Omada = "omada";
    public const string ArubaOs8 = "aruba-os8";
    public const string ArubaInstant = "aruba-instant";
    public const string Cisco9800 = "cisco-9800";

    /// <summary>Merkmal „als WLAN-Controller eingetragen“ mit der Plattform-ID; der Port steht in <see cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "wlan.listed";
    public const string PortFingerprint = "wlan.port";
    /// <summary>Eingetragene Controller-Kennung (Omada-ID), falls der Controller sie nicht ohne Anmeldung nennt.</summary>
    public const string ControllerIdFingerprint = "wlan.controllerId";

    public static IReadOnlyList<WlanPlatform> All { get; } =
    [
        // UniFi OS (Cloud Key, Dream Machine, Cloud Gateway) auf 443; ein selbst betriebener Controller meist auf 8443 (unifi:8443).
        new(UniFi, "Ubiquiti", "UniFi Network", WlanApiKind.UniFi, 443,
            new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword }),
        // Software-Controller auf 8043 (so auch die Beispiele des Herstellers), Hardware-Controller (OC200/OC300) meist 443
        // (omada:443). Nur der Schlüssel der Plattform: API-Schlüssel oder „Client-ID:Secret“, nie Benutzer und Kennwort, damit
        // UniFi-Kennwörter und Omada-Secrets nie beim jeweils anderen Hersteller landen.
        new(Omada, "TP-Link", "Omada", WlanApiKind.Omada, 8043, new HashSet<CredentialKind> { CredentialKind.ApiKey }, ControllerIdInListing: true),
        // Aruba: REST-API an 4343, nur Benutzer und Kennwort. AOS 8 an den Mobility Conductor bzw. Controller, Instant an die
        // IPv4-Adresse des virtuellen Controllers (Conductor-AP; die API ist dort mit „allow-rest-api“ einzuschalten).
        new(ArubaOs8, "HPE Aruba", "Mobility Controller (AOS 8)", WlanApiKind.ArubaOs8, 4343, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
        new(ArubaInstant, "HPE Aruba", "Instant (virtueller Controller)", WlanApiKind.ArubaInstant, 4343, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
        // Catalyst 9800: RESTCONF an 443 (HTTPS-Server des Controllers), nur Benutzer und Kennwort (Basic bei jeder Anfrage).
        new(Cisco9800, "Cisco", "Catalyst 9800 (RESTCONF)", WlanApiKind.CiscoRestconf, 443, new HashSet<CredentialKind> { CredentialKind.UserPassword }),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Plattformen, die einen API-Schlüssel annehmen.</summary>
    public static IReadOnlyList<WlanPlatform> KeyPlatforms => [.. All.Where(p => p.CredentialKinds.Contains(CredentialKind.ApiKey))];

    /// <summary>Plattform eines API-Schlüssel-Profils mit dem Zweck „Nur WLAN-Controller“ (Plattform-ID im Benutzerfeld).</summary>
    public static WlanPlatform? KeyPlatform(CredentialProfile profile) =>
        profile is { Kind: CredentialKind.ApiKey, Purpose: CredentialPurpose.Wlan }
            ? KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, profile.UserName?.Trim(), StringComparison.OrdinalIgnoreCase))
            : null;

    /// <summary>Plattform zu einem Listeneintrag wie „unifi“, „unifi:8443“ oder „omada@…“ (ohne weitere Prüfung, siehe <see cref="Parse"/>).</summary>
    public static WlanPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', '@')[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Plattform und Port aus „plattform[:port][@kennung]“; null, wenn kein Controller oder Port bzw. Kennung ungültig sind.</summary>
    public static (WlanPlatform Platform, int Port)? Parse(string? entry) => ParseFull(entry) is { } p ? (p.Platform, p.Port) : null;

    /// <summary>Controller-Kennung aus „plattform[:port]@kennung“ (nur Omada), sonst null.</summary>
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

    /// <summary>Eingetragene Controller-Kennung eines Ziels (Omada-ID) oder null.</summary>
    public static string? ListedControllerId(Target target) => target.Fingerprint(ControllerIdFingerprint);

    /// <summary>Eingetragener Controller eines Ziels mit Port.</summary>
    public static (WlanPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }
}
