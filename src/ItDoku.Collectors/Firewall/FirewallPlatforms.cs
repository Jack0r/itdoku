using System.Globalization;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Firewall;

/// <summary>Eine Firewall-Plattform, die ITDoku über ihre API liest.</summary>
public sealed record FirewallPlatform(string Id, string Vendor, string Family, FirewallApiKind Api, int DefaultPort, CredentialKind CredentialKind)
{
    public string Name => $"{Vendor} {Family}";
}

/// <summary>
/// Firewalls nur über die Geräteliste des Projekts (z. B. „10.0.0.1=fortigate“ oder „10.0.0.1=sophos:4444“): Der API-Schlüssel
/// geht nie an ein Gerät, das nur eine Erkennung (SNMP, HTTPS-Startseite) für eine Firewall hält. SNMP liefert für nicht
/// eingetragene Firewalls nur einen Hinweis.
/// </summary>
public static partial class FirewallPlatforms
{
    public const string FortiGate = "fortigate";
    public const string PanOs = "panos";
    public const string Sophos = "sophos";

    /// <summary>Merkmal „als Firewall eingetragen“ mit der Plattform-ID; der Port steht in <see cref="PortFingerprint"/>.</summary>
    public const string ListedFingerprint = "firewall.listed";
    public const string PortFingerprint = "firewall.port";

    /// <summary>Von SNMP veröffentlicht („Adresse|Plattform“): nur damit Linux ein erkanntes Firewall-Gerät auslässt, nie für die API.</summary>
    public const string SnmpPublishedKey = "firewall.snmp-platform";

    /// <summary>Ob die SNMP-Kennung dieses Ziels eine Firewall meldet.</summary>
    public static bool DetectedBySnmp(Target target, IReadOnlyDictionary<string, string> snmpPublished) =>
        snmpPublished.Keys.Any(v => v.StartsWith(target.Address.Trim() + "|", StringComparison.OrdinalIgnoreCase));

    public static IReadOnlyList<FirewallPlatform> All { get; } =
    [
        new(FortiGate, "Fortinet", "FortiGate", FirewallApiKind.FortiGate, 443, CredentialKind.ApiKey),
        new(PanOs, "Palo Alto Networks", "PAN-OS", FirewallApiKind.PanOs, 443, CredentialKind.ApiKey),
        new(Sophos, "Sophos", "Firewall (SFOS)", FirewallApiKind.Sophos, 4444, CredentialKind.UserPassword),
    ];

    public static IReadOnlyList<string> Ids => [.. All.Select(p => p.Id)];

    /// <summary>Plattformen, die einen API-Schlüssel verwenden (FortiGate, PAN-OS).</summary>
    public static IReadOnlyList<FirewallPlatform> KeyPlatforms => [.. All.Where(p => p.CredentialKind == CredentialKind.ApiKey)];

    /// <summary>Plattform eines API-Schlüssel-Profils: steht als Plattform-ID im Benutzerfeld (ein Schlüssel hat keinen Benutzer).</summary>
    public static FirewallPlatform? KeyPlatform(CredentialProfile profile) =>
        profile.Kind == CredentialKind.ApiKey ? KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, profile.UserName?.Trim(), StringComparison.OrdinalIgnoreCase)) : null;

    /// <summary>Plattform zu einem Listeneintrag wie „fortigate“ oder „fortigate:8443“ (ohne Port-Prüfung, siehe <see cref="Parse"/>).</summary>
    public static FirewallPlatform? Find(string? entry) =>
        entry is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, entry.Split(':', 2)[0].Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Plattform und Port aus „plattform[:port]“; null, wenn keine Firewall oder der Port ungültig ist.</summary>
    public static (FirewallPlatform Platform, int Port)? Parse(string? entry)
    {
        if (Find(entry) is not { } platform) return null;
        var parts = entry!.Split(':', 2);
        if (parts.Length == 1) return (platform, platform.DefaultPort);
        return int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? (platform, port)
            : null;
    }

    /// <summary>Eingetragene Firewall eines Ziels mit Port.</summary>
    public static (FirewallPlatform Platform, int Port)? Listed(Target target)
    {
        if (target.Fingerprint(ListedFingerprint) is not { } id || All.FirstOrDefault(p => p.Id == id) is not { } platform) return null;
        return (platform, int.TryParse(target.Fingerprint(PortFingerprint), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : platform.DefaultPort);
    }

    /// <summary>
    /// Firewall aus der SNMP-Kennung (nur für den Hinweis „eintragen“, nie für eine Anmeldung): FortiGate 12356.101, Palo Alto
    /// 25461, Sophos SFOS 2604.5; ersatzweise die Beschreibung.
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

    /// <summary>Hinweis im SNMP-Ergebnis, wenn eine Firewall erkannt, aber nicht für die API eingetragen ist.</summary>
    public static string ListHint(FirewallPlatform platform, string address) =>
        $"{platform.Name} über SNMP erkannt: Für Regeln, NAT und VPN in die Geräteliste eintragen (z. B. {address}={platform.Id}) "
        + "und ein Profil mit dem Zweck „Nur Firewalls (API)“ anlegen.";

    // Auch „FortiGate-60F“ (Modell mit Bindestrich), nicht aber „MyFortiGate“ oder „FortiGateX“.
    [GeneratedRegex(@"(?<![\w.\-])FortiGate(?![\w.])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FortiText();

    [GeneratedRegex(@"^Palo Alto Networks\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PanText();

    [GeneratedRegex(@"(?<![\w.\-])(?:Sophos\s+(?:XG|XGS|Firewall)|SFOS)(?![\w.\-])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex SophosText();
}
