using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Die Liste „Adresse=Plattform“ des Projekts: eine Liste für Netzwerkgeräte, Speichersysteme (SSH-CLI) und Firewalls (API,
/// optional mit Port: „10.0.0.1=fortigate:8443“); die Plattform entscheidet, welcher Collector das Gerät liest.
/// </summary>
public static class DeviceList
{
    /// <summary>Alle Plattform-Kurznamen (Hinweise im Assistenten und in der Befehlszeile).</summary>
    public static IReadOnlyList<string> Ids => [.. NetPlatforms.Ids, .. StoragePlatforms.Ids, .. FirewallPlatforms.Ids];

    /// <summary>
    /// Übernimmt die Liste in die Ziele: Eingetragene Adressen gelten als Gerät dieser Plattform; fehlt eine in der Suche, wird
    /// sie als Ziel ergänzt (die Zielbereich-Prüfung beim Verbinden gilt weiter).
    /// </summary>
    /// <param name="deselected">Adressen, die der Techniker im Assistenten abgewählt hat: Ein Listeneintrag holt sie nicht zurück.</param>
    /// <remarks>Ändert die übergebenen Ziele nicht (eingetragene werden kopiert): Sonst blieben sie nach dem Entfernen eines
    /// Eintrags für den nächsten Lauf derselben Sitzung „eingetragen“.</remarks>
    public static IReadOnlyList<Target> Apply(IReadOnlyList<Target> targets, IReadOnlyList<NetworkDeviceEntry> entries,
        IReadOnlyCollection<string>? deselected = null)
    {
        if (entries.Count == 0) return targets;
        var list = targets.ToList();
        foreach (var entry in entries)
        {
            var firewall = FirewallPlatforms.Parse(entry.Platform);
            var (fingerprint, id, kind) = NetPlatforms.Find(entry.Platform) is { } net
                ? (NetPlatforms.ListedFingerprint, net.Id, TargetKind.NetworkDevice)
                : StoragePlatforms.Find(entry.Platform) is { } storage
                    ? (StoragePlatforms.ListedFingerprint, storage.Id, TargetKind.Storage)
                    : firewall is { } f
                        ? (FirewallPlatforms.ListedFingerprint, f.Platform.Id, TargetKind.NetworkDevice)
                        : throw new ArgumentException($"Unbekannte Plattform „{entry.Platform}“ für {entry.Address}");
            var address = entry.Address.Trim();
            if (deselected?.Any(d => SameAddress(d, address)) == true) continue;
            var index = list.FindIndex(t => SameAddress(t.Address, address));
            var target = index < 0 ? new Target { Address = address } : Copy(list[index]);
            target.Fingerprints.Remove(NetPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(StoragePlatforms.ListedFingerprint);
            target.Fingerprints.Remove(FirewallPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(FirewallPlatforms.PortFingerprint);
            target.Fingerprints[fingerprint] = id;
            if (firewall is { } listed) target.Fingerprints[FirewallPlatforms.PortFingerprint] = listed.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            target.Kind = kind;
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
            return "Adresse des Geräts fehlt oder enthält Leerzeichen.";
        // Nur IP-Adresse oder Hostname: „10.0.0.1@host“ oder „host/pfad“ ergäben in einer Adresse einen anderen Host.
        if (Uri.CheckHostName(address.Trim()) == UriHostNameType.Unknown)
            return $"„{address.Trim()}“ ist keine IP-Adresse und kein Hostname.";
        if (string.IsNullOrWhiteSpace(platform))
            return $"Eintrag „{address.Trim()}“: Format Adresse=Plattform, z. B. 10.0.0.2=cisco-ios.";
        if (FirewallPlatforms.Find(platform) is not null)
            return FirewallPlatforms.Parse(platform) is null ? $"Eintrag „{address.Trim()}={platform}“: Port muss eine Zahl von 1 bis 65535 sein." : null;
        if (platform.Contains(':', StringComparison.Ordinal))
            return $"Eintrag „{address.Trim()}={platform}“: Einen Port gibt es nur bei Firewalls (z. B. 10.0.0.1=fortigate:8443).";
        if (NetPlatforms.Find(platform) is null && StoragePlatforms.Find(platform) is null)
            return $"Unbekannte Plattform „{platform}“; möglich: {string.Join(", ", Ids)}.";
        return null;
    }
}
