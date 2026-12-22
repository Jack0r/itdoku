using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Redfish;

/// <summary>
/// Server hardware via Redfish on the BMC (iDRAC, iLO, iRMC, XClarity …). Logon via Basic over HTTPS, GET only.
/// BMCs have their own accounts: domain profiles never go there (otherwise every failed attempt would count at the DC), and a
/// rejection applies only to this device (see <see cref="AuthenticationFailedException.TargetOnly"/>).
/// </summary>
public sealed class RedfishCollector : ICollector
{
    public string Name => "redfish";
    public string DisplayName => Tr("Server hardware (Redfish)");
    public CollectorCategory Category => CollectorCategory.Hardware;
    public CredentialPurpose Purpose => CredentialPurpose.Bmc;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>
    /// Detection has already read the Redfish root (without logon). Not listed storage systems (e.g. PowerVault ME5 with
    /// Redfish): they are not a server BMC, and BMC or "all" profiles should not burden their accounts.
    /// </summary>
    public bool AppliesTo(Target target) =>
        target.Fingerprints.ContainsKey("redfish.version") && target.Fingerprint(StorageCli.StoragePlatforms.ListedFingerprint) is null;

    /// <summary>Neither domain accounts nor explicitly local Windows accounts (".\Administrator").</summary>
    public bool Accepts(CredentialProfile profile) => !CollectionRunner.IsDomainAccount(profile) && !CollectionRunner.IsWindowsLocalAccount(profile);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } c
            ? c
            : throw new InvalidOperationException(Tr("Redfish needs a profile with user and password."));
        await RedfishReader.ReadAsync(ctx, credential, BaseUri(ctx.Target), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The address where detection found Redfish, not the name from reverse lookup: a stale DNS entry or one pointing to the
    /// operating system would otherwise send the password to another machine.
    /// Basic needs no name (unlike Kerberos).
    /// </summary>
    internal static Uri BaseUri(Target target) => RedfishReader.BaseUri(target.Address);
}
