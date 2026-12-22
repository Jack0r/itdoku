using ItDoku.Core;

namespace ItDoku.Collectors.Engine;

/// <summary>A platform for which an API key profile can be created (firewall or Wi-Fi controller).</summary>
public sealed record ApiKeyPlatform(string Id, string Name, string Family, CredentialPurpose Purpose);

/// <summary>
/// All platforms with an API key in one place (wizard, command line, profile list): the platform ID is in the profile's user
/// field, the purpose follows from the platform. So a UniFi key never goes to a FortiGate and vice versa.
/// </summary>
public static class ApiKeyPlatforms
{
    public static IReadOnlyList<ApiKeyPlatform> All { get; } =
    [
        .. Firewall.FirewallPlatforms.KeyPlatforms.Select(p => new ApiKeyPlatform(p.Id, p.Name, p.Family, CredentialPurpose.Firewall)),
        .. Wlan.WlanPlatforms.KeyPlatforms.Select(p => new ApiKeyPlatform(p.Id, p.Name, p.Family, CredentialPurpose.Wlan)),
    ];

    /// <summary>Platform for an ID such as "fortigate" or "unifi"; null if there is none with a key.</summary>
    public static ApiKeyPlatform? Find(string? id) => All.FirstOrDefault(p => string.Equals(p.Id, id?.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Platform of an API key profile (ID and purpose must match).</summary>
    public static ApiKeyPlatform? Of(CredentialProfile profile) =>
        profile.Kind == CredentialKind.ApiKey && Find(profile.UserName) is { } p && p.Purpose == profile.Purpose ? p : null;

    /// <summary>Profile for an API key of this platform (command line).</summary>
    public static CredentialProfile Profile(ApiKeyPlatform platform, System.Security.SecureString? secret) => new()
    {
        Name = Tr($"{platform.Family} (API key)"), Kind = CredentialKind.ApiKey, UserName = platform.Id, Secret = secret, Purpose = platform.Purpose,
    };
}
