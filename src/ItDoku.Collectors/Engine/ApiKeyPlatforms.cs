using ItDoku.Core;

namespace ItDoku.Collectors.Engine;

/// <summary>Eine Plattform, für die ein API-Schlüssel-Profil angelegt werden kann (Firewall oder WLAN-Controller).</summary>
public sealed record ApiKeyPlatform(string Id, string Name, string Family, CredentialPurpose Purpose);

/// <summary>
/// Alle Plattformen mit API-Schlüssel an einer Stelle (Assistent, Befehlszeile, Profilliste): Die Plattform-ID steht im
/// Benutzerfeld des Profils, der Zweck folgt aus der Plattform. So geht ein UniFi-Schlüssel nie an eine FortiGate und umgekehrt.
/// </summary>
public static class ApiKeyPlatforms
{
    public static IReadOnlyList<ApiKeyPlatform> All { get; } =
    [
        .. Firewall.FirewallPlatforms.KeyPlatforms.Select(p => new ApiKeyPlatform(p.Id, p.Name, p.Family, CredentialPurpose.Firewall)),
        .. Wlan.WlanPlatforms.KeyPlatforms.Select(p => new ApiKeyPlatform(p.Id, p.Name, p.Family, CredentialPurpose.Wlan)),
    ];

    /// <summary>Plattform zu einer ID wie „fortigate“ oder „unifi“; null, wenn es keine mit Schlüssel ist.</summary>
    public static ApiKeyPlatform? Find(string? id) => All.FirstOrDefault(p => string.Equals(p.Id, id?.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Plattform eines API-Schlüssel-Profils (ID und Zweck müssen zusammenpassen).</summary>
    public static ApiKeyPlatform? Of(CredentialProfile profile) =>
        profile.Kind == CredentialKind.ApiKey && Find(profile.UserName) is { } p && p.Purpose == profile.Purpose ? p : null;

    /// <summary>Profil für einen API-Schlüssel dieser Plattform (Befehlszeile).</summary>
    public static CredentialProfile Profile(ApiKeyPlatform platform, System.Security.SecureString? secret) => new()
    {
        Name = $"{platform.Family} (API-Schlüssel)", Kind = CredentialKind.ApiKey, UserName = platform.Id, Secret = secret, Purpose = platform.Purpose,
    };
}
