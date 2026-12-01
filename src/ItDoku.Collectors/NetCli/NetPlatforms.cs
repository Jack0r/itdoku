using System.Text.RegularExpressions;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.NetCli;

/// <summary>
/// Ein gelesener Abschnitt: Schlüssel in den Rohdaten und der feste Befehl. <paramref name="Optional"/>: Fehlt der Befehl in
/// manchen Versionen (z. B. 6 GHz erst ab 17.7), ist seine Ablehnung kein Hinweis wert.
/// </summary>
public sealed record NetRead(string Key, string Command, bool Optional = false);

/// <summary>
/// Eine Geräteplattform für die SSH-CLI: feste Befehle (wörtlich, keine Muster), damit die Freigabeliste genau das enthält,
/// was gesendet wird. <see cref="Setup"/> schaltet nur das Blättern dieser Sitzung ab.
/// </summary>
public sealed record NetPlatform(string Id, string Vendor, string Family, IReadOnlyList<string> Setup, IReadOnlyList<NetRead> Reads, string ConfigCommand, bool SupportsEnable)
{
    public string Name => $"{Vendor} {Family}";

    /// <summary>Alle Befehle dieser Plattform; jede Zeile wörtlich (Regex.Escape), nichts darüber hinaus.</summary>
    public IReadOnlyList<string> Commands => [.. Setup, .. Reads.Select(r => r.Command), ConfigCommand];

    public IReadOnlyList<string> AllowPatterns => Commands.Select(Regex.Escape).ToArray();
}

/// <summary>Die unterstützten Plattformen und die Erkennung aus Liste, SNMP und SSH-Banner.</summary>
public static class NetPlatforms
{
    public const string CiscoIos = "cisco-ios";
    public const string ArubaCx = "aruba-cx";
    public const string ProCurve = "hpe-procurve";
    public const string Comware = "hpe-comware";
    public const string DellOs10 = "dell-os10";
    public const string Cisco9800Cli = "cisco-9800-cli";

    /// <summary>sysObjectIDs der 9800 nach CISCO-PRODUCTS-MIB (Stand 10/2024): 9800-CL, -40, -80, -L-C, -L-F. Nicht der EWC auf einem AP.</summary>
    private static readonly HashSet<string> C9800ObjectIds = new(StringComparer.Ordinal)
    {
        "1.3.6.1.4.1.9.1.2391", "1.3.6.1.4.1.9.1.2530", "1.3.6.1.4.1.9.1.2669", "1.3.6.1.4.1.9.1.2860", "1.3.6.1.4.1.9.1.2861",
    };

    /// <summary>Merkmal am Ziel für eingetragene Geräte (aus der Projektliste).</summary>
    public const string ListedFingerprint = "netcli.platform";

    /// <summary>Hinterlegter Wert „Adresse|Plattform“ aus dem SNMP-Lauf (<see cref="RunShared.Publish"/>).</summary>
    public const string SnmpPublishedKey = "netcli.snmp-platform";

    /// <summary>Erkennungsquelle „in der Projektliste eingetragen“.</summary>
    public const string SourceListed = "eingetragen";

    public static IReadOnlyList<NetPlatform> All { get; } =
    [
        new(CiscoIos, "Cisco", "IOS / IOS-XE", ["terminal length 0", "terminal width 0"],
        [
            new("version", "show version"),
            new("inventory", "show inventory"),
            new("interfaces", "show interfaces status"),
            new("addresses", "show ip interface brief"),
            new("vlans", "show vlan brief"),
            new("lldp", "show lldp neighbors detail"),
            new("cdp", "show cdp neighbors detail"),
        ], "show running-config", SupportsEnable: true),
        new(ArubaCx, "HPE Aruba", "AOS-CX", ["no page"],
        [
            new("version", "show version"),
            new("system", "show system"),
            new("interfaces", "show interface brief"),
            new("vlans", "show vlan"),
            new("lldp", "show lldp neighbor-info detail"),
        ], "show running-config", SupportsEnable: false),
        new(ProCurve, "HPE Aruba", "ProCurve / ArubaOS-Switch", ["no page"],
        [
            new("system", "show system"),
            new("modules", "show modules"),
            new("interfaces", "show interfaces brief"),
            new("vlans", "show vlans"),
            new("lldp", "show lldp info remote-device detail"),
        ], "show running-config", SupportsEnable: false),
        new(Comware, "HPE", "Comware", ["screen-length disable"],
        [
            new("version", "display version"),
            new("manuinfo", "display device manuinfo"),
            new("interfaces", "display interface brief"),
            new("vlans", "display vlan brief"),
            new("lldp", "display lldp neighbor-information verbose"),
        ], "display current-configuration", SupportsEnable: false),
        new(DellOs10, "Dell", "OS10", ["terminal length 0"],
        [
            new("version", "show version"),
            new("inventory", "show inventory"),
            new("interfaces", "show interface status"),
            new("vlans", "show vlan"),
            new("lldp", "show lldp neighbors detail"),
        ], "show running-configuration", SupportsEnable: false),
        // WLAN-Controller: die Grunddaten wie bei IOS (ohne Switch-Ports), dazu APs, Funkmodule und WLANs. Keiner dieser Befehle gibt
        // laut Cisco Schlüssel aus; WLAN-Sicherheit, Policy-Profile, Tags und RADIUS kommen aus der geschwärzten Konfiguration.
        new(Cisco9800Cli, "Cisco", "Catalyst 9800 (SSH-CLI)", ["terminal length 0", "terminal width 0"],
        [
            new("version", "show version"),
            new("inventory", "show inventory"),
            new("addresses", "show ip interface brief"),
            new("vlans", "show vlan brief", Optional: true),
            new("lldp", "show lldp neighbors detail"),
            new("cdp", "show cdp neighbors detail"),
            new("wlans", "show wlan summary"),
            new("aps", "show ap summary"),
            new("aptags", "show ap tag summary"),
            new("radio24", "show ap dot11 24ghz summary"),
            new("radio5", "show ap dot11 5ghz summary"),
            new("radio6", "show ap dot11 6ghz summary", Optional: true),
        ], "show running-config", SupportsEnable: true),
    ];

    public static NetPlatform? Find(string? id) =>
        id is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Kurznamen für Assistent und Befehlszeile.</summary>
    public static IReadOnlyList<string> Ids => All.Select(p => p.Id).ToArray();

    /// <summary>
    /// Plattform aus der SNMP-Kennung (sysObjectID) und sysDescr. Cisco nur mit „IOS“ und ohne „NX-OS“ in sysDescr (NX-OS,
    /// ASA und andere haben eigene Befehle). Dell nur OS10 (OS9 und PowerConnect sprechen eine andere CLI).
    /// </summary>
    public static string? FromSnmp(string? objectId, string? description)
    {
        if (objectId is null) return null;
        var oid = objectId.TrimStart('.');
        var descr = description ?? "";
        // Vor dem allgemeinen Cisco-Zweig: Ein 9800 ist sonst ein „IOS“-Switch.
        if (C9800ObjectIds.Contains(oid) || oid.StartsWith("1.3.6.1.4.1.9.", StringComparison.Ordinal) && (descr.Contains("C9800 Software", StringComparison.Ordinal) || descr.Contains("C9800-CL Software", StringComparison.Ordinal)))
            return Cisco9800Cli;
        if (oid.StartsWith("1.3.6.1.4.1.9.", StringComparison.Ordinal)
            && descr.Contains("IOS", StringComparison.Ordinal) && !descr.Contains("NX-OS", StringComparison.OrdinalIgnoreCase))
            return CiscoIos;
        if (oid.StartsWith("1.3.6.1.4.1.47196.", StringComparison.Ordinal)) return ArubaCx;
        if (oid.StartsWith("1.3.6.1.4.1.11.2.3.7.11.", StringComparison.Ordinal)) return ProCurve;
        if (oid.StartsWith("1.3.6.1.4.1.25506.", StringComparison.Ordinal)) return Comware;
        if (oid.StartsWith("1.3.6.1.4.1.674.", StringComparison.Ordinal) && descr.Contains("OS10", StringComparison.Ordinal)) return DellOs10;
        return null;
    }

    /// <summary>
    /// Plattform aus dem SSH-Banner, nur wo er eindeutig ist: Cisco IOS („SSH-2.0-Cisco-1.25“) und Comware. Aruba-CX, Dell OS10
    /// und NX-OS melden sich mit OpenSSH wie ein Linux-Server; die erkennt ITDoku nur über SNMP oder die Liste.
    /// </summary>
    public static string? FromBanner(string? banner)
    {
        if (banner is null or { Length: > 255 }) return null;
        if (banner.StartsWith("SSH-2.0-Cisco-", StringComparison.OrdinalIgnoreCase) || banner.StartsWith("SSH-1.99-Cisco-", StringComparison.OrdinalIgnoreCase))
            return CiscoIos;
        if (banner.Contains("Comware", StringComparison.OrdinalIgnoreCase)) return Comware;
        return null;
    }

    /// <summary>
    /// Welche Plattform ein Ziel hat: eingetragen (Liste) vor SNMP vor Banner. Null heißt „kein bekanntes Netzwerkgerät“.
    /// </summary>
    public static (NetPlatform Platform, string Source)? Detect(Target target, IReadOnlyDictionary<string, string> snmpPublished)
    {
        if (Find(target.Fingerprint(ListedFingerprint)) is { } listed) return (listed, SourceListed);
        var prefix = target.Address.Trim() + "|";
        foreach (var value in snmpPublished.Keys)
            if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && Find(value[prefix.Length..]) is { } snmp)
                return (snmp, "SNMP");
        if (Find(FromBanner(target.Fingerprint("ssh.banner"))) is { } banner) return (banner, "SSH-Banner");
        return null;
    }
}
