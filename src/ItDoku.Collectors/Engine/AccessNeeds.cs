using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.StorageApi;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Vsphere;
using ItDoku.Collectors.Wlan;
using ItDoku.Core.Access;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Was ein Gerät braucht, damit ITDoku es auslesen kann (Hinweis „braucht: …“ im Assistenten), aus dem
/// <see cref="AccessCatalog"/>. Gefragt wird mit dem Ziel nach Anwendung der Geräteliste (Plattform je Gerät).
/// </summary>
public static class AccessNeeds
{
    public static string For(Target target)
    {
        var guides = Guides(target);
        var text = string.Join(" oder ", guides.Select(AccessCatalog.Need));
        // Ohne gewählte Plattform werden Firewalls, WLAN-Controller und Speicher-APIs nie gelesen: darauf hinweisen.
        return PlatformOf(target) is null && target.Kind is TargetKind.Unknown or TargetKind.Printer or TargetKind.Other or TargetKind.Storage or TargetKind.NetworkDevice
            ? text + ", oder in der Liste die Plattform wählen"
            : text;
    }

    /// <summary>Passende Katalogeinträge, der wahrscheinlichste zuerst (Hinweis zum markierten Gerät zeigt deren Einrichtung).</summary>
    public static IReadOnlyList<AccessGuide> Guides(Target target)
    {
        var listed = AccessCatalog.ForPlatform(PlatformOf(target));
        // Ein WLAN-Controller auf einem Windows- oder Linux-Server behält seine Art (DeviceList.ApplyWlan): beides nennen.
        if (listed is not null && !(target.Fingerprint(WlanPlatforms.ListedFingerprint) is not null && target.Kind is TargetKind.Windows or TargetKind.Linux))
            return [listed];
        var byKind = ByKind(target);
        return listed is null ? byKind : [listed, .. byKind];
    }

    private static AccessGuide[] ByKind(Target target)
    {
        if (target.Fingerprint(ProxmoxFingerprints.Server) is not null) return Keys("proxmox");
        if (target.Fingerprint(VsphereFingerprints.ApiType) is { } api) return Keys(api == "HostAgent" ? "esxi" : "vcenter");
        return target.Kind switch
        {
            // Am Domänencontroller gelten nur Domänenkonten (AD vor Windows).
            TargetKind.Windows => CollectorCatalog.IsDomainController(target) ? Keys("activedirectory", "windows") : Keys("windows"),
            TargetKind.Linux => Keys("linux"),
            TargetKind.Bmc => Keys("bmc"),
            TargetKind.Hypervisor => Keys("vcenter", "esxi", "proxmox"),
            TargetKind.NetworkDevice => Keys("snmp", "netcli"),
            TargetKind.Storage => Keys("storagecli"),
            _ => Keys("snmp"),
        };
    }

    /// <summary>Katalogeintrag für eine Abfrage dieses Collectors an diesem Ziel (Behebung im Protokoll).</summary>
    public static string? GuideKey(string collector, Target target) => AccessCatalog.Find(collector, PlatformOf(target))?.Key;

    /// <summary>In der Geräteliste gewählte Plattform (Firewall, WLAN, Speicher, Netzwerkgerät), sonst null.</summary>
    public static string? PlatformOf(Target target) =>
        target.Fingerprint(FirewallPlatforms.ListedFingerprint)
        ?? target.Fingerprint(WlanPlatforms.ListedFingerprint)
        ?? target.Fingerprint(StorageApiPlatforms.ListedFingerprint)
        ?? target.Fingerprint(StoragePlatforms.ListedFingerprint)
        ?? target.Fingerprint(NetPlatforms.ListedFingerprint);

    private static AccessGuide[] Keys(params string[] keys) => [.. keys.Select(k => AccessCatalog.ByKey(k)!)];
}
