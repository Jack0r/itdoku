using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// VMware vCenter via the vSphere web service. vCenter accounts always have a domain (SSO such as itdoku@vsphere.local or a
/// connected AD domain); a profile without a domain (such as "root" for ESXi) is not tried here, because if rejected it would
/// disable the profile for the whole run and then be missing for the ESXi hosts.
/// </summary>
public sealed class VcenterCollector : ICollector
{
    public string Name => "vcenter";
    public string DisplayName => "VMware vCenter";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>Discovery has found a vCenter service without logon.</summary>
    public bool AppliesTo(Target target) => target.Fingerprint(VsphereFingerprints.ApiType) == "VirtualCenter";

    /// <summary>
    /// Only profiles with the purpose "Virtualization only" (decided this way): this way a Windows or admin password never
    /// reaches a service that poses as vCenter with an unchecked certificate, and a rejection by vCenter never disables the
    /// profile with which Windows is read.
    /// </summary>
    public bool Accepts(CredentialProfile profile) =>
        profile.Purpose == CredentialPurpose.Virtualization && CollectionRunner.IsDomainAccount(profile);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct) =>
        await VsphereReader.ReadAsync(ctx, UserPassword(ctx), "VirtualCenter", deviceAccounts: false, ct).ConfigureAwait(false);

    internal static CredentialProfile UserPassword(CollectContext ctx) => ctx.Credential is { Kind: CredentialKind.UserPassword } c
        ? c
        : throw new InvalidOperationException(Tr("vSphere needs a profile with user and password."));
}

/// <summary>
/// Single ESXi host. Hosts managed by a vCenter read in this run are skipped without logon (by default ESXi locks root after 5
/// failed attempts). Accounts as with BMCs: only without a domain; a rejection applies to this host only.
/// </summary>
public sealed class EsxiCollector : ICollector
{
    public string Name => "esxi";
    public string DisplayName => "VMware ESXi";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    public bool AppliesTo(Target target) => target.Fingerprint(VsphereFingerprints.ApiType) == "HostAgent";

    /// <summary>Neither domain accounts (failed attempts would count on the DC) nor local Windows accounts.</summary>
    public bool Accepts(CredentialProfile profile) => !CollectionRunner.IsDomainAccount(profile) && !CollectionRunner.IsWindowsLocalAccount(profile);

    /// <summary>Read all vCenters first: then it is known which hosts are already documented.</summary>
    public string? RunsAfter => "vcenter";

    /// <summary>
    /// Skip only if a vCenter actually delivered this host in this run. If the vCenter could not be read, the host is read
    /// directly (decided this way: better data than a gap).
    /// </summary>
    public string? SkipReason(Target target, RunShared shared)
    {
        var managed = shared.Published(VsphereReader.ManagedHostsKey);
        foreach (var id in new[] { target.Address, target.HostName, ShortName(target.HostName) })
            if (!string.IsNullOrWhiteSpace(id) && managed.TryGetValue(id, out var vcenter))
                return Tr($"Documented via vCenter {vcenter} (no separate logon on the host)");
        return null;
    }

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct) =>
        await VsphereReader.ReadAsync(ctx, VcenterCollector.UserPassword(ctx), "HostAgent", deviceAccounts: true, ct).ConfigureAwait(false);

    private static string? ShortName(string? name) => name?.Split('.')[0] is { Length: > 0 } s && s != name ? s : null;
}

/// <summary>Attributes that discovery takes from the vSphere service description without logon.</summary>
public static class VsphereFingerprints
{
    /// <summary>VirtualCenter or HostAgent.</summary>
    public const string ApiType = "vsphere.apiType";
    public const string Version = "vsphere.version";
    public const string Build = "vsphere.build";
    public const string Product = "vsphere.product";
    public const string InstanceUuid = "vsphere.instanceUuid";
}
