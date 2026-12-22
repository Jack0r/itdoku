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
/// What a device needs so that ITDoku can read it (hint "needs: …" in the wizard), from the <see cref="AccessCatalog"/>. Asked
/// with the target after applying the device list (platform per device).
/// </summary>
public static class AccessNeeds
{
    public static string For(Target target)
    {
        var guides = Guides(target);
        var text = string.Join(Tr(" or "), guides.Select(AccessCatalog.Need));
        // Without a chosen platform, firewalls, Wi-Fi controllers and storage APIs are never read: point that out.
        return PlatformOf(target) is null && target.Kind is TargetKind.Unknown or TargetKind.Printer or TargetKind.Other or TargetKind.Storage or TargetKind.NetworkDevice
            ? Tr($"{text}, or choose the platform in the list")
            : text;
    }

    /// <summary>Matching catalog entries, the most likely first (the hint for the marked device shows its setup).</summary>
    public static IReadOnlyList<AccessGuide> Guides(Target target)
    {
        var listed = AccessCatalog.ForPlatform(PlatformOf(target));
        // A Wi-Fi controller on a Windows or Linux server keeps its kind (DeviceList.ApplyWlan): name both.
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
            // On a domain controller only domain accounts apply (AD before Windows).
            TargetKind.Windows => CollectorCatalog.IsDomainController(target) ? Keys("activedirectory", "windows") : Keys("windows"),
            TargetKind.Linux => Keys("linux"),
            TargetKind.Bmc => Keys("bmc"),
            TargetKind.Hypervisor => Keys("vcenter", "esxi", "proxmox"),
            TargetKind.NetworkDevice => Keys("snmp", "netcli"),
            TargetKind.Storage => Keys("storagecli"),
            _ => Keys("snmp"),
        };
    }

    /// <summary>Catalog entry for a query of this collector on this target (remedy in the log).</summary>
    public static string? GuideKey(string collector, Target target) => AccessCatalog.Find(collector, PlatformOf(target))?.Key;

    /// <summary>Platform chosen in the device list (firewall, Wi-Fi, storage, network device), otherwise null.</summary>
    public static string? PlatformOf(Target target) =>
        target.Fingerprint(FirewallPlatforms.ListedFingerprint)
        ?? target.Fingerprint(WlanPlatforms.ListedFingerprint)
        ?? target.Fingerprint(StorageApiPlatforms.ListedFingerprint)
        ?? target.Fingerprint(StoragePlatforms.ListedFingerprint)
        ?? target.Fingerprint(NetPlatforms.ListedFingerprint);

    private static AccessGuide[] Keys(params string[] keys) => [.. keys.Select(k => AccessCatalog.ByKey(k)!)];
}
