using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Netzwerkgeräte (Switches, Router, Access Points) über SNMP mit Standard-MIBs, nur GET/GETBULK.
/// SNMP-Profile (v3 oder v2c-Community) gehen nur hierher. Gefragt werden Systeme, die die Suche nicht als Windows,
/// Hypervisor oder Management-Board erkannt hat, und eingetragene Ziele (so entschieden: eine v2c-Community geht im
/// Klartext und soll nicht an jeden Server).
/// </summary>
public sealed class SnmpCollector : ICollector
{
    public string Name => "snmp";
    public string DisplayName => "Netzwerkgerät (SNMP)";
    public CollectorCategory Category => CollectorCategory.Network;
    // SNMP-Profile haben keinen eigenen Zweck: Die Art legt fest, dass sie nur hierher gehen.
    public CredentialPurpose Purpose => CredentialPurpose.All;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.SnmpV3, CredentialKind.SnmpCommunity };

    /// <summary>UDP-Port der Agenten; nur Tests setzen einen anderen (Test-Agent auf freiem Port).</summary>
    internal int Port { get; init; } = 161;

    /// <summary>Zeitlimit je Anfrage; nur Tests setzen ein kürzeres (siehe <see cref="SnmpReader.RequestTimeout"/>).</summary>
    internal TimeSpan RequestTimeout { get; init; } = SnmpReader.RequestTimeout;

    public bool AppliesTo(Target target) =>
        target.Kind is not (TargetKind.Windows or TargetKind.Hypervisor or TargetKind.Bmc)
        // Auch ohne Einstufung nicht, wo die Suche einen anderen Dienst sicher erkannt hat.
        && !target.Fingerprints.ContainsKey("redfish.version")
        && !target.Fingerprints.ContainsKey(VsphereFingerprints.ApiType)
        && !target.Fingerprints.ContainsKey(ProxmoxFingerprints.Server);

    /// <summary>v3 vor v2c: Wo ein Gerät beides kann, soll keine Community im Klartext hinausgehen.</summary>
    public IEnumerable<CredentialProfile> Order(IEnumerable<CredentialProfile> profiles) =>
        profiles.OrderBy(p => p.Kind == CredentialKind.SnmpV3 ? 0 : 1);

    /// <summary>Kein Profil bekam eine Antwort: meist schlicht kein SNMP. Eine v3-Ablehnung zeigt dagegen, dass SNMP läuft.</summary>
    public bool IsAbsent(IReadOnlyList<string> rejections) =>
        rejections.Count > 0 && rejections.All(r => r.Contains(SnmpTexts.NoAnswer, StringComparison.Ordinal));

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.SnmpV3 or CredentialKind.SnmpCommunity } c
            ? c
            : throw new InvalidOperationException("SNMP braucht ein SNMP-Profil.");
        await SnmpReader.ReadAsync(ctx, credential, Port, RequestTimeout, ct).ConfigureAwait(false);
    }
}
