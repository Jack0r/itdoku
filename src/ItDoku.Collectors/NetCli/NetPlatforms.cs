using System.Text.RegularExpressions;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.NetCli;

/// <summary>Ein gelesener Abschnitt: Schlüssel in den Rohdaten und der feste Befehl.</summary>
public sealed record NetRead(string Key, string Command);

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
    /// <summary>
    /// Übernimmt die Projektliste in die Ziele: Eingetragene Adressen gelten als Netzwerkgerät dieser Plattform; fehlt eine in
    /// der Suche, wird sie als Ziel ergänzt (die Zielbereich-Prüfung beim Verbinden gilt weiter). Abgewählte bleiben abgewählt.
    /// </summary>
    /// <param name="deselected">Adressen, die der Techniker im Assistenten abgewählt hat: Ein Listeneintrag holt sie nicht zurück.</param>
    /// <remarks>Ändert die übergebenen Ziele nicht (eingetragene werden kopiert): Sonst blieben sie nach dem Entfernen eines
    /// Eintrags für den nächsten Lauf derselben Sitzung „eingetragen“.</remarks>
    public static IReadOnlyList<Target> ApplyList(IReadOnlyList<Target> targets, IReadOnlyList<NetworkDeviceEntry> entries,
        IReadOnlyCollection<string>? deselected = null)
    {
        if (entries.Count == 0) return targets;
        var list = targets.ToList();
        foreach (var entry in entries)
        {
            var platform = Find(entry.Platform) ?? throw new ArgumentException($"Unbekannte Plattform „{entry.Platform}“ für {entry.Address}");
            var address = entry.Address.Trim();
            if (deselected?.Any(d => SameAddress(d, address)) == true) continue;
            var index = list.FindIndex(t => SameAddress(t.Address, address));
            var target = index < 0 ? new Target { Address = address } : Copy(list[index]);
            target.Fingerprints[ListedFingerprint] = platform.Id;
            target.Kind = TargetKind.NetworkDevice;
            if (index < 0) list.Add(target);
            else list[index] = target;
        }
        return list;
    }

    /// <summary>Gleiche Adresse (Leerraum und Groß-/Kleinschreibung egal), wie überall bei Listen und SNMP-Kennungen.</summary>
    public static bool SameAddress(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    private static Target Copy(Target t) => new()
    {
        Address = t.Address, HostName = t.HostName, Kind = t.Kind, Excluded = t.Excluded,
        OpenPorts = new SortedSet<int>(t.OpenPorts),
        Fingerprints = new SortedDictionary<string, string>(t.Fingerprints, StringComparer.OrdinalIgnoreCase),
    };

    /// <summary>Prüfung einer Listenzeile „Adresse=Plattform“ (Assistent, Befehlszeile): Fehlertext oder null.</summary>
    public static string? EntryProblem(string address, string platform)
    {
        if (string.IsNullOrWhiteSpace(address) || address.Trim().Contains(' ', StringComparison.Ordinal))
            return "Adresse des Netzwerkgeräts fehlt oder enthält Leerzeichen.";
        if (string.IsNullOrWhiteSpace(platform))
            return $"Eintrag „{address.Trim()}“: Format Adresse=Plattform, z. B. 10.0.0.2=cisco-ios.";
        if (Find(platform) is null)
            return $"Unbekannte Plattform „{platform}“; möglich: {string.Join(", ", Ids)}.";
        return null;
    }
}
