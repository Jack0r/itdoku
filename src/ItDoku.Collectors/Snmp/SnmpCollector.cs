using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Network devices (switches, routers, access points) via SNMP with standard MIBs, GET/GETBULK only.
/// SNMP profiles (v3 or v2c community) go only here. Queried are systems that discovery has not recognized as Windows,
/// hypervisor or management board, and listed targets (decided this way: a v2c community travels in plain text and should not
/// go to every server).
/// </summary>
public sealed class SnmpCollector : ICollector
{
    public string Name => "snmp";
    public string DisplayName => Tr("Network device (SNMP)");
    public CollectorCategory Category => CollectorCategory.Network;
    // SNMP profiles have no purpose of their own: the kind determines that they only go here.
    public CredentialPurpose Purpose => CredentialPurpose.All;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.SnmpV3, CredentialKind.SnmpCommunity };

    /// <summary>UDP port of the agents; only tests set a different one (test agent on a free port).</summary>
    internal int Port { get; init; } = 161;

    /// <summary>Timeout per request; only tests set a shorter one (see <see cref="SnmpReader.RequestTimeout"/>).</summary>
    internal TimeSpan RequestTimeout { get; init; } = SnmpReader.RequestTimeout;

    public bool AppliesTo(Target target) =>
        target.Kind is not (TargetKind.Windows or TargetKind.Hypervisor or TargetKind.Bmc)
        // Not even without classification where discovery has reliably recognized a different service.
        && !target.Fingerprints.ContainsKey("redfish.version")
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>v3 before v2c: where a device supports both, no community should go out in plain text.</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SnmpV3 ? 0 : 1);

    /// <summary>No profile got a response: mostly simply no SNMP. A v3 rejection, however, shows that SNMP is running.</summary>
    public bool IsAbsent(IReadOnlyList<string> rejections) =>
        rejections.Count > 0 && rejections.All(r => r.Contains(SnmpTexts.NoAnswer, StringComparison.Ordinal));

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.SnmpV3 or CredentialKind.SnmpCommunity } c
            ? c
            : throw new InvalidOperationException(Tr("SNMP needs an SNMP profile."));
        await SnmpReader.ReadAsync(ctx, credential, Port, RequestTimeout, ct).ConfigureAwait(false);
    }
}
