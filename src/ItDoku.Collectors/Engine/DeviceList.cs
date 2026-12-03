using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageApi;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Wlan;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Die Liste „Adresse=Plattform“ des Projekts: eine Liste für Netzwerkgeräte, Speichersysteme (SSH-CLI oder API, die API optional
/// mit Port: „10.0.0.60=netapp-ontap:8443“), Firewalls (API, ebenso mit Port: „10.0.0.1=fortigate:8443“) und WLAN-Controller (API,
/// ebenso mit Port); die Plattform entscheidet, welcher Collector das Gerät liest.
/// </summary>
public static class DeviceList
{
    /// <summary>Alle Plattform-Kurznamen (Hinweise im Assistenten und in der Befehlszeile).</summary>
    public static IReadOnlyList<string> Ids => [.. NetPlatforms.Ids, .. StoragePlatforms.Ids, .. StorageApiPlatforms.Ids, .. FirewallPlatforms.Ids, .. WlanPlatforms.Ids];

    /// <summary>
    /// Befehlszeilen-Option, unter der eine Plattform eingetragen wird, und ihre Art für Fehlermeldungen; null bei unbekannter
    /// Plattform (die meldet <see cref="EntryProblem"/>). Speicher über SSH-CLI und API teilen sich --storage-device.
    /// </summary>
    public static (string Option, string What)? CliOption(string? platform) =>
        FirewallPlatforms.Find(platform) is not null ? ("firewall-device", "eine Firewall")
        : WlanPlatforms.Find(platform) is not null ? ("wlan-device", "ein WLAN-Controller")
        : StoragePlatforms.Find(platform) is not null || StorageApiPlatforms.Find(platform) is not null ? ("storage-device", "ein Speichersystem")
        : NetPlatforms.Find(platform) is not null ? ("network-device", "ein Netzwerkgerät")
        : null;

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
            if (WlanPlatforms.Parse(entry.Platform) is { } wlan)
            {
                ApplyWlan(list, entry.Address.Trim(), wlan.Platform, wlan.Port, WlanPlatforms.ControllerId(entry.Platform), deselected);
                continue;
            }
            var firewall = FirewallPlatforms.Parse(entry.Platform);
            var storageApi = StorageApiPlatforms.Parse(entry.Platform);
            var (fingerprint, id, kind) = NetPlatforms.Find(entry.Platform) is { } net
                ? (NetPlatforms.ListedFingerprint, net.Id, TargetKind.NetworkDevice)
                : StoragePlatforms.Find(entry.Platform) is { } storage
                    ? (StoragePlatforms.ListedFingerprint, storage.Id, TargetKind.Storage)
                    : storageApi is { } s
                        ? (StorageApiPlatforms.ListedFingerprint, s.Platform.Id, TargetKind.Storage)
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
            target.Fingerprints.Remove(StorageApiPlatforms.ListedFingerprint);
            target.Fingerprints.Remove(StorageApiPlatforms.PortFingerprint);
            target.Fingerprints[fingerprint] = id;
            if (firewall is { } listed) target.Fingerprints[FirewallPlatforms.PortFingerprint] = listed.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (storageApi is { } api) target.Fingerprints[StorageApiPlatforms.PortFingerprint] = api.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            target.Kind = kind;
            if (index < 0) list.Add(target);
            else list[index] = target;
        }
        return list;
    }

    /// <summary>
    /// WLAN-Controller: nur das Merkmal (mit Port) dazu, Art und übrige Einträge des Ziels bleiben. Ein Controller auf einem
    /// Windows- oder Linux-Server wird so weiter als Server gelesen, und ein Netzwerkgerät mit Controller (Cisco 9800) bleibt
    /// ein Netzwerkgerät.
    /// </summary>
    private static void ApplyWlan(List<Target> list, string address, WlanPlatform platform, int port, string? controllerId, IReadOnlyCollection<string>? deselected)
    {
        if (deselected?.Any(d => SameAddress(d, address)) == true) return;
        var index = list.FindIndex(t => SameAddress(t.Address, address));
        var target = index < 0 ? new Target { Address = address } : Copy(list[index]);
        target.Fingerprints[WlanPlatforms.ListedFingerprint] = platform.Id;
        target.Fingerprints[WlanPlatforms.PortFingerprint] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (controllerId is null) target.Fingerprints.Remove(WlanPlatforms.ControllerIdFingerprint);
        else target.Fingerprints[WlanPlatforms.ControllerIdFingerprint] = controllerId;
        if (index < 0) list.Add(target);
        else list[index] = target;
    }

    /// <summary>Gleiche Adresse (Leerraum und Groß-/Kleinschreibung egal), wie überall bei Listen und SNMP-Kennungen.</summary>
    public static bool SameAddress(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    internal static Target Copy(Target t) => new()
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
        if (StorageApiPlatforms.Find(platform) is not null)
            return StorageApiPlatforms.Parse(platform) is null ? $"Eintrag „{address.Trim()}={platform}“: Port muss eine Zahl von 1 bis 65535 sein." : null;
        if (WlanPlatforms.Find(platform) is not null)
            return WlanPlatforms.Parse(platform) is not null ? null
                : platform.Contains('@', StringComparison.Ordinal)
                    ? $"Eintrag „{address.Trim()}={platform}“: Eine Controller-Kennung gibt es nur bei Omada (omada@<Omada-ID>, nur Buchstaben und Ziffern)."
                    : $"Eintrag „{address.Trim()}={platform}“: Port muss eine Zahl von 1 bis 65535 sein.";
        if (platform.Contains(':', StringComparison.Ordinal))
            return $"Eintrag „{address.Trim()}={platform}“: Einen Port gibt es nur bei Firewalls, WLAN-Controllern und Speicher-APIs (z. B. 10.0.0.1=fortigate:8443).";
        if (NetPlatforms.Find(platform) is null && StoragePlatforms.Find(platform) is null)
            return $"Unbekannte Plattform „{platform}“; möglich: {string.Join(", ", Ids)}.";
        return null;
    }
}
