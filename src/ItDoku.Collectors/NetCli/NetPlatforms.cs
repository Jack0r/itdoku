using System.Text.RegularExpressions;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.NetCli;

/// <summary>
/// A section that is read: key in the raw data and the fixed command. <paramref name="Optional"/>: if the command is missing in
/// some versions (e.g. 6 GHz only from 17.7), its rejection is not worth a hint.
/// </summary>
public sealed record NetRead(string Key, string Command, bool Optional = false);

/// <summary>
/// A device platform for the SSH CLI: fixed commands (verbatim, no patterns), so that the allow list contains exactly what is
/// sent. <see cref="Setup"/> only turns off paging for this session.
/// </summary>
public sealed record NetPlatform(string Id, string Vendor, string Family, IReadOnlyList<string> Setup, IReadOnlyList<NetRead> Reads, string ConfigCommand, bool SupportsEnable)
{
    public string Name => $"{Vendor} {Family}";

    /// <summary>All commands of this platform; each line verbatim (Regex.Escape), nothing beyond that.</summary>
    public IReadOnlyList<string> Commands => [.. Setup, .. Reads.Select(r => r.Command), ConfigCommand];

    public IReadOnlyList<string> AllowPatterns => Commands.Select(Regex.Escape).ToArray();
}

/// <summary>The supported platforms and detection from list, SNMP and SSH banner.</summary>
public static class NetPlatforms
{
    public const string CiscoIos = "cisco-ios";
    public const string ArubaCx = "aruba-cx";
    public const string ProCurve = "hpe-procurve";
    public const string Comware = "hpe-comware";
    public const string DellOs10 = "dell-os10";
    public const string Cisco9800Cli = "cisco-9800-cli";

    /// <summary>sysObjectIDs of the 9800 according to CISCO-PRODUCTS-MIB (as of 10/2024): 9800-CL, -40, -80, -L-C, -L-F. Not
    /// the EWC on an AP.</summary>
    private static readonly HashSet<string> C9800ObjectIds = new(StringComparer.Ordinal)
    {
        "1.3.6.1.4.1.9.1.2391", "1.3.6.1.4.1.9.1.2530", "1.3.6.1.4.1.9.1.2669", "1.3.6.1.4.1.9.1.2860", "1.3.6.1.4.1.9.1.2861",
    };

    /// <summary>Fingerprint on the target for listed devices (from the project list).</summary>
    public const string ListedFingerprint = "netcli.platform";

    /// <summary>Stored value "address|platform" from the SNMP run (<see cref="RunShared.Publish"/>).</summary>
    public const string SnmpPublishedKey = "netcli.snmp-platform";

    /// <summary>Detection source "listed in the project list".</summary>
    public static string SourceListed => Tr("listed");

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
        // WLAN controller: the basic data as for IOS (without switch ports), plus APs, radios and WLANs. According to Cisco
        // none of these commands output keys; WLAN security, policy profiles, tags and RADIUS come from the redacted
        // configuration.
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

    /// <summary>Short names for wizard and command line.</summary>
    public static IReadOnlyList<string> Ids => All.Select(p => p.Id).ToArray();

    /// <summary>
    /// Platform from the SNMP identifier (sysObjectID) and sysDescr. Cisco only with "IOS" and without "NX-OS" in sysDescr
    /// (NX-OS, ASA and others have their own commands). Dell only OS10 (OS9 and PowerConnect speak a different CLI).
    /// </summary>
    public static string? FromSnmp(string? objectId, string? description)
    {
        if (objectId is null) return null;
        var oid = objectId.TrimStart('.');
        var descr = description ?? "";
        // Before the general Cisco branch: otherwise a 9800 is an "IOS" switch.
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
    /// Platform from the SSH banner, only where it is unambiguous: Cisco IOS ("SSH-2.0-Cisco-1.25") and Comware. Aruba CX, Dell
    /// OS10 and NX-OS identify themselves with OpenSSH like a Linux server; ITDoku recognizes them only via SNMP or the list.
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
    /// Which platform a target has: listed (list) before SNMP before banner. Null means "no known network device".
    /// </summary>
    public static (NetPlatform Platform, string Source)? Detect(Target target, IReadOnlyDictionary<string, string> snmpPublished)
    {
        if (Find(target.Fingerprint(ListedFingerprint)) is { } listed) return (listed, SourceListed);
        var prefix = target.Address.Trim() + "|";
        foreach (var value in snmpPublished.Keys)
            if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && Find(value[prefix.Length..]) is { } snmp)
                return (snmp, "SNMP");
        if (Find(FromBanner(target.Fingerprint("ssh.banner"))) is { } banner) return (banner, Tr("SSH banner"));
        return null;
    }
}
