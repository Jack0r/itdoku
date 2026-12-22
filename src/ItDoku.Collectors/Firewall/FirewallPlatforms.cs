using System.Globalization;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Firewall;

/// <summary>A firewall platform that ITDoku reads via its API.</summary>
public sealed record FirewallPlatform(string Id, string Vendor, string Family, FirewallApiKind Api, int DefaultPort, CredentialKind CredentialKind)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// Firewalls only via the project's device list (e.g. "10.0.0.1=fortigate" or "10.0.0.1=sophos:4444"): the API key never goes
/// to a device that only a detection (SNMP, HTTPS start page) takes for a firewall. For firewalls not listed, SNMP only yields
/// a note.
/// </summary>
public static partial class FirewallPlatforms
{
    public const string FortiGate = "fortigate";
    public const string PanOs = "panos";
    public const string Sophos = "sophos";

    /// <summary>Fact "listed as a firewall" with the platform ID; the port is in <see cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "firewall.listed";
    public const string PortFingerprint = "firewall.port";

    /// <summary>Published by SNMP ("address|platform"): only so that Linux leaves out a detected firewall device, never for the
    /// API.</summary>
    public const string SnmpPublishedKey = "firewall.snmp-platform";

    /// <summary>Whether this target's SNMP identification reports a firewall.</summary>
    public static bool DetectedBySnmp(Target target, IReadOnlyDictionary<string, string> snmpPublished) =>
        snmpPublished.Keys.Any(v => v.StartsWith(target.Address.Trim() + "|", StringComparison.OrdinalIgnoreCase));

    public static IReadOnlyList<FirewallPlatform> All { get; } =
    [
        new(FortiGate, "Fortinet", "FortiGate", FirewallApiKind.FortiGate, 443, CredentialKind.ApiKey),
        new(PanOs, "Palo Alto Networks", "PAN-OS", FirewallApiKind.PanOs, 443, CredentialKind.ApiKey),
        new(Sophos, "Sophos", "Firewall (SFOS)", FirewallApiKind.Sophos, 4444, CredentialKind.UserPassword),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Platforms that use an API key (FortiGate, PAN-OS).</summary>
    public static IReadOnlyList<FirewallPlatform> KeyPlatforms => [.. All.Where(p => p.CredentialKind == CredentialKind.ApiKey)];

    /// <summary>Platform of an API key profile: stored as the platform ID in the user field (a key has no user).</summary>
    public static FirewallPlatform? KeyPlatform(CredentialProfile profile) =>
        profile.Kind == CredentialKind.ApiKey ? KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, profile.UserName?.Trim(), StringComparison.OrdinalIgnoreCase)) : null;

    /// <summary>Platform for a list entry such as "fortigate" or "fortigate:8443" (without port check, see <see
    /// cref="Parse"/>).</summary>
    public static FirewallPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', 2)[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Platform and port from "platform[:port]"; null if it is not a firewall or the port is invalid.</summary>
    public static (FirewallPlatform Platform, int Port)? Parse(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var parts = entry!.Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port)
            : null;
    }

    /// <summary>Listed firewall of a target, with port.</summary>
    public static (FirewallPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }

    /// <summary>
    /// Firewall from the SNMP identifier (only for the "add to list" hint, never for a logon): FortiGate 12356.101, Palo Alto
    /// 25461, Sophos SFOS 2604.5; otherwise the description.
    /// </summary>
    public static FirewallPlatform? FromSnmp(string? objectId, string? description)
    {
        var oid = objectId?.Trim().TrimStart('.') ?? "";
        if (oid.StartsWith("1.3.6.1.4.1.12356.101.", StringComparison.Ordinal)) return All[0];
        if (oid.StartsWith("1.3.6.1.4.1.25461.", StringComparison.Ordinal)) return All[1];
        if (oid.StartsWith("1.3.6.1.4.1.2604.5.", StringComparison.Ordinal)) return All[2];
        if (description is null) return null;
        if (FortiText().IsMatch(description)) return All[0];
        if (PanText().IsMatch(description)) return All[1];
        if (SophosText().IsMatch(description)) return All[2];
        return null;
    }

    /// <summary>Hint in the SNMP result when a firewall is detected but not listed for the API.</summary>
    public static string ListHint(FirewallPlatform platform, string address) =>
        Tr($"{platform.Name} detected via SNMP: for rules, NAT and VPN, add it to the device list (e.g. {address}={platform.Id}) and "
           + $"create a profile with the purpose \"Firewalls only (API)\".");

    // Also "FortiGate-60F" (model with hyphen), but not "MyFortiGate" or "FortiGateX".
    [GeneratedRegex(@"(?<![\w.\-])FortiGate(?![\w.])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FortiText();

    [GeneratedRegex(@"^Palo Alto Networks\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PanText();

    [GeneratedRegex(@"(?<![\w.\-])(?:Sophos\s+(?:XG|XGS|Firewall)|SFOS)(?![\w.\-])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex SophosText();
}
