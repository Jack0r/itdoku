using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Vsphere;

/// <summary>
/// VMware vCenter über den vSphere-Webdienst. vCenter-Konten haben immer eine Domäne (SSO wie itdoku@vsphere.local
/// oder eine angebundene AD-Domäne); ein Profil ohne Domäne (etwa „root“ für ESXi) wird hier nicht versucht, weil es
/// abgelehnt das Profil für den ganzen Lauf sperrte und dann an den ESXi-Hosts fehlte.
/// </summary>
public sealed class VcenterCollector : ICollector
{
    public string Name => "vcenter";
    public string DisplayName => "VMware vCenter";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>Die Erkennung hat ohne Anmeldung einen vCenter-Dienst gefunden.</summary>
    public bool AppliesTo(Target target) => target.Fingerprint(VsphereFingerprints.ApiType) == "VirtualCenter";

    /// <summary>
    /// Nur Profile mit dem Zweck „Nur Virtualisierung“ (so entschieden): Ein Windows- oder Admin-Kennwort erreicht so nie
    /// einen Dienst, der sich bei ungeprüftem Zertifikat als vCenter ausgibt, und eine Ablehnung am vCenter sperrt nie das
    /// Profil, mit dem Windows gelesen wird.
    /// </summary>
    public bool Accepts(CredentialProfile profile) =>
        profile.Purpose == CredentialPurpose.Virtualization && CollectionRunner.IsDomainAccount(profile);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct) =>
        await VsphereReader.ReadAsync(ctx, UserPassword(ctx), "VirtualCenter", deviceAccounts: false, ct).ConfigureAwait(false);

    internal static CredentialProfile UserPassword(CollectContext ctx) => ctx.Credential is { Kind: CredentialKind.UserPassword } c
        ? c
        : throw new InvalidOperationException("vSphere braucht ein Profil mit Benutzer und Kennwort.");
}

/// <summary>
/// Einzelner ESXi-Host. Hosts, die ein im Lauf gelesenes vCenter verwaltet, werden ohne Anmeldung ausgelassen
/// (ESXi sperrt root standardmäßig nach 5 Fehlversuchen). Konten wie bei BMCs: nur ohne Domäne, eine Ablehnung gilt
/// nur für diesen Host.
/// </summary>
public sealed class EsxiCollector : ICollector
{
    public string Name => "esxi";
    public string DisplayName => "VMware ESXi";
    public CollectorCategory Category => CollectorCategory.Virtualization;
    public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    public bool AppliesTo(Target target) => target.Fingerprint(VsphereFingerprints.ApiType) == "HostAgent";

    /// <summary>Weder Domänenkonten (Fehlversuche zählten am DC) noch lokale Windows-Konten.</summary>
    public bool Accepts(CredentialProfile profile) => !CollectionRunner.IsDomainAccount(profile) && !CollectionRunner.IsWindowsLocalAccount(profile);

    /// <summary>Erst alle vCenter lesen: Danach steht fest, welche Hosts schon dokumentiert sind.</summary>
    public string? RunsAfter => "vcenter";

    /// <summary>
    /// Auslassen nur, wenn ein vCenter diesen Host im Lauf tatsächlich geliefert hat. Ließ sich das vCenter nicht
    /// lesen, wird der Host direkt gelesen (so entschieden: lieber Daten als eine Lücke).
    /// </summary>
    public string? SkipReason(Target target, RunShared shared)
    {
        var managed = shared.Published(VsphereReader.ManagedHostsKey);
        foreach (var id in new[] { target.Address, target.HostName, ShortName(target.HostName) })
            if (!string.IsNullOrWhiteSpace(id) && managed.TryGetValue(id, out var vcenter))
                return $"Wird über vCenter {vcenter} dokumentiert (keine eigene Anmeldung am Host)";
        return null;
    }

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct) =>
        await VsphereReader.ReadAsync(ctx, VcenterCollector.UserPassword(ctx), "HostAgent", deviceAccounts: true, ct).ConfigureAwait(false);

    private static string? ShortName(string? name) => name?.Split('.')[0] is { Length: > 0 } s && s != name ? s : null;
}

/// <summary>Merkmale, die die Erkennung ohne Anmeldung aus der vSphere-Dienstbeschreibung übernimmt.</summary>
public static class VsphereFingerprints
{
    /// <summary>VirtualCenter oder HostAgent.</summary>
    public const string ApiType = "vsphere.apiType";
    public const string Version = "vsphere.version";
    public const string Build = "vsphere.build";
    public const string Product = "vsphere.product";
    public const string InstanceUuid = "vsphere.instanceUuid";
}
