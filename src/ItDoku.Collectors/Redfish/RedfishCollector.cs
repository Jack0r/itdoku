using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Redfish;

/// <summary>
/// Server-Hardware über Redfish am BMC (iDRAC, iLO, iRMC, XClarity …). Anmeldung per Basic über HTTPS, nur GET.
/// BMCs haben eigene Konten: Domänenprofile gehen nie dorthin (jeder Fehlversuch zählte sonst am DC), und eine
/// Ablehnung gilt nur für dieses Gerät (siehe <see cref="AuthenticationFailedException.TargetOnly"/>).
/// </summary>
public sealed class RedfishCollector : ICollector
{
    public string Name => "redfish";
    public string DisplayName => "Server-Hardware (Redfish)";
    public CollectorCategory Category => CollectorCategory.Hardware;
    public CredentialPurpose Purpose => CredentialPurpose.Bmc;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };

    /// <summary>
    /// Die Erkennung hat das Redfish-Stammverzeichnis (ohne Anmeldung) schon gelesen. Eingetragene Speichersysteme nicht (z. B.
    /// PowerVault ME5 mit Redfish): Sie sind kein Server-BMC, und BMC- oder „alle“-Profile sollen ihre Konten nicht belasten.
    /// </summary>
    public bool AppliesTo(Target target) =>
        target.Fingerprints.ContainsKey("redfish.version") && target.Fingerprint(StorageCli.StoragePlatforms.ListedFingerprint) is null;

    /// <summary>Weder Domänenkonten noch ausdrücklich lokale Windows-Konten („.\Administrator“).</summary>
    public bool Accepts(CredentialProfile profile) => !CollectionRunner.IsDomainAccount(profile) && !CollectionRunner.IsWindowsLocalAccount(profile);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } c
            ? c
            : throw new InvalidOperationException("Redfish braucht ein Profil mit Benutzer und Kennwort.");
        await RedfishReader.ReadAsync(ctx, credential, BaseUri(ctx.Target), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Die Adresse, an der die Erkennung Redfish gefunden hat, nicht der Name aus der Rückwärtsauflösung: Ein veralteter
    /// oder auf das Betriebssystem zeigender DNS-Eintrag schickte das Kennwort sonst an einen anderen Rechner.
    /// Basic braucht keinen Namen (anders als Kerberos).
    /// </summary>
    internal static Uri BaseUri(Target target) => RedfishReader.BaseUri(target.Address);
}
