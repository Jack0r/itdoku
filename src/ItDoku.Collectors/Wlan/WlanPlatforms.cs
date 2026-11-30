using System.Globalization;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Wlan;

/// <summary>Ein WLAN-Controller, den ITDoku über seine API liest.</summary>
public sealed record WlanPlatform(string Id, string Vendor, string Family, WlanApiKind Api, int DefaultPort, IReadOnlySet<CredentialKind> CredentialKinds)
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

    /// <summary>Merkmal „als WLAN-Controller eingetragen“ mit der Plattform-ID; der Port steht in <see cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "wlan.listed";
    public const string PortFingerprint = "wlan.port";

    public static IReadOnlyList<WlanPlatform> All { get; } =
    [
        // UniFi OS (Cloud Key, Dream Machine, Cloud Gateway) auf 443; ein selbst betriebener Controller meist auf 8443 (unifi:8443).
        new(UniFi, "Ubiquiti", "UniFi Network", WlanApiKind.UniFi, 443,
            new HashSet<CredentialKind> { CredentialKind.ApiKey, CredentialKind.UserPassword }),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Plattformen, die einen API-Schlüssel annehmen.</summary>
    public static IReadOnlyList<WlanPlatform> KeyPlatforms => [.. All.Where(p => p.CredentialKinds.Contains(CredentialKind.ApiKey))];

    /// <summary>Plattform eines API-Schlüssel-Profils mit dem Zweck „Nur WLAN-Controller“ (Plattform-ID im Benutzerfeld).</summary>
    public static WlanPlatform? KeyPlatform(CredentialProfile profile) =>
        profile is { Kind: CredentialKind.ApiKey, Purpose: CredentialPurpose.Wlan }
            ? KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, profile.UserName?.Trim(), StringComparison.OrdinalIgnoreCase))
            : null;

    /// <summary>Plattform zu einem Listeneintrag wie „unifi“ oder „unifi:8443“ (ohne Port-Prüfung, siehe <see cref="Parse"/>).</summary>
    public static WlanPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', 2)[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Plattform und Port aus „plattform[:port]“; null, wenn kein Controller oder der Port ungültig ist.</summary>
    public static (WlanPlatform Platform, int Port)? Parse(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var parts = entry!.Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port)
            : null;
    }

    /// <summary>Eingetragener Controller eines Ziels mit Port.</summary>
    public static (WlanPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }
}
