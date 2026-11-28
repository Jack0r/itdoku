using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ldap;

namespace ItDoku.Collectors.ActiveDirectory;

/// <summary>
/// Active Directory über LDAP (nur lesen, nur der angegebene DC). Je DC: Grunddaten und Replikationspartner.
/// Gesamtstruktur und Domäne werden je Lauf nur einmal gelesen, vom ersten DC, der es schafft
/// (<see cref="RunShared"/>); die übrigen DCs derselben Domäne liefern nur ihre eigenen Daten.
/// </summary>
public sealed class AdCollector : ICollector
{
    public string Name => "activedirectory";
    public string DisplayName => "Active Directory";
    public CollectorCategory Category => CollectorCategory.Directory;
    public CredentialPurpose Purpose => CredentialPurpose.Windows;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.CurrentUser, CredentialKind.UserPassword };

    /// <summary>Domänencontroller: Kerberos (88) und LDAP (389) offen. Ob es wirklich AD ist, prüft SafeLdap vor der Anmeldung.</summary>
    public bool AppliesTo(Target target) => target.OpenPorts.Contains(88) && target.OpenPorts.Contains(389);

    /// <summary>
    /// Ein DC hat keine lokalen Konten: ".\admin" oder "admin" träfe dort das gleichnamige Domänenkonto (Fehlversuch)
    /// und sperrte das Profil auch für die Server, für die es gedacht war. Dieselbe Regel wie im Runner.
    /// </summary>
    public bool Accepts(CredentialProfile profile) =>
        profile.Kind != CredentialKind.UserPassword || CollectionRunner.IsDomainAccount(profile);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } ? ctx.Credential : null;
        ctx.Step("LDAP-Verbindung aufbauen");
        SafeLdap ldap;
        try
        {
            ldap = await SafeLdap.ConnectAsync(ctx.Transport, ctx.Target.ConnectName, credential, ct).ConfigureAwait(false);
        }
        catch (NotActiveDirectoryException ex)
        {
            // Ports 88/389 offen, aber kein AD (z. B. OpenLDAP, FreeIPA, NAS): nichts zu dokumentieren, kein Fehler.
            ctx.Output.Status = CollectStatus.Skipped;
            ctx.Output.Warnings.Add(ex.Message);
            return;
        }
        using (ldap)
            await CollectAsync(ctx, ldap, DateTimeOffset.Now).ConfigureAwait(false);
    }

    /// <summary>Auswertung ohne Verbindungsaufbau (testbar mit Beispieldaten).</summary>
    internal static async Task CollectAsync(CollectContext ctx, ILdapReader ldap, DateTimeOffset now)
    {
        var data = ctx.Output.Data;
        // Ohne RootDSE ist nichts weiter möglich: kein Abschnitt, sondern ein Fehler des Auftrags.
        ctx.Step("Domänencontroller lesen");
        var (rootJson, root) = AdReader.ReadRootDse(ldap);
        data["dc"] = rootJson;
        // Bind und eine Abfrage sind gelungen: Das Profil gilt als bestätigt. Muss vor OnceAsync stehen,
        // sonst wartete ein anderer Auftrag mit demselben Profil auf die Profilsperre, während dieser auf ihn wartet.
        ctx.MarkAuthenticated();

        // Ein Name mit mehreren Adressen kann zu einem anderen DC führen als gedacht: dann nicht stillschweigend zuordnen.
        var reported = rootJson["dnsHostName"]?.GetValue<string>();
        var expected = ctx.Target.HostName ?? ctx.Target.Address;
        // Kurzname ("dc1") gegen den ersten Teil vergleichen, sonst den vollen Namen; IP-Adressen nicht.
        var compare = expected.Contains('.', StringComparison.Ordinal) ? reported : reported?.Split('.')[0];
        if (reported is not null && !System.Net.IPAddress.TryParse(expected, out _)
            && !string.Equals(compare, expected.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
            ctx.Output.Warnings.Add($"Verbunden mit {reported}, erwartet war {expected}: Die Daten dieses Auftrags stammen von {reported}.");

        await ctx.SectionAsync("Replikation lesen", () =>
        {
            var warnings = new List<string>();
            data["replication"] = AdReader.ReadReplication(ldap, root, warnings);
            if (warnings.Count == 0) return;
            ctx.Output.Warnings.AddRange(warnings);
            ctx.Output.Status = CollectStatus.Partial;
        }).ConfigureAwait(false);

        await ctx.OnceAsync("ad-forest:" + root.ForestDn, async () =>
        {
            var forest = new JsonObject();
            var core = false;
            await ctx.SectionAsync("Gesamtstruktur lesen", () =>
            {
                forest = AdReader.ReadForestCore(ldap, root, rootJson["forestFunctionality"]?.GetValue<long>());
                core = true;
            }).ConfigureAwait(false);
            if (!core) return false;
            data["forest"] = forest;
            await ctx.SectionAsync("Standorte lesen", () => AdReader.ReadSites(ldap, root, forest)).ConfigureAwait(false);
            await ctx.SectionAsync("Domänencontroller der Gesamtstruktur lesen", () => forest["domainControllers"] = AdReader.ReadDomainControllers(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("Optionale Features lesen", () => forest["optionalFeatures"] = AdReader.ReadOptionalFeatures(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("LAPS-Schema prüfen", () => forest["lapsSchema"] = AdReader.ReadLapsSchema(ldap, root)).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);

        await ctx.OnceAsync("ad-domain:" + root.DomainDn, async () =>
        {
            var domain = new JsonObject();
            var core = false;
            await ctx.SectionAsync("Domäne lesen", () =>
            {
                domain = AdReader.ReadDomainCore(ldap, root);
                core = true;
            }).ConfigureAwait(false);
            if (!core) return false;
            data["domain"] = domain;
            var sid = domain["sid"]?.GetValue<string>();
            await ctx.SectionAsync("Feingranulare Kennwortrichtlinien lesen", () => domain["fineGrainedPolicies"] = AdReader.ReadFineGrainedPolicies(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("Vertrauensstellungen lesen", () => domain["trusts"] = AdReader.ReadTrusts(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("Organisationseinheiten lesen", () => domain["organizationalUnits"] = AdReader.ReadOrganizationalUnits(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("Gruppenrichtlinien lesen", () => domain["gpos"] = AdReader.ReadGpos(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync("Privilegierte Gruppen lesen", () => domain["privilegedGroups"] = AdReader.ReadPrivilegedGroups(ldap, root, sid)).ConfigureAwait(false);
            await ctx.SectionAsync("Benutzerkonten auswerten", () => domain["users"] = AdReader.UserStatistics(AdReader.SearchUsers(ldap, root), now)).ConfigureAwait(false);
            await ctx.SectionAsync("Computerkonten auswerten", () => domain["computers"] = AdReader.ComputerStatistics(AdReader.SearchComputers(ldap, root), now)).ConfigureAwait(false);
            await ctx.SectionAsync("Hinweise auf Entra Connect suchen", () => domain["entraConnect"] = AdReader.ReadEntraConnect(ldap, root)).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);
    }
}
