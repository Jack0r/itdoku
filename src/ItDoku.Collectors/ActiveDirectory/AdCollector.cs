using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ldap;

namespace ItDoku.Collectors.ActiveDirectory;

/// <summary>
/// Active Directory via LDAP (read-only, only the specified DC). Per DC: basic data and replication partners.
/// Forest and domain are read only once per run, by the first DC that manages it
/// (<see cref="RunShared"/>); the other DCs of the same domain only supply their own data.
/// </summary>
public sealed class AdCollector : ICollector
{
    public string Name => "activedirectory";
    public string DisplayName => "Active Directory";
    public CollectorCategory Category => CollectorCategory.Directory;
    public CredentialPurpose Purpose => CredentialPurpose.Windows;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.CurrentUser, CredentialKind.UserPassword };

    /// <summary>Domain controller: Kerberos (88) and LDAP (389) open. Whether it really is AD is checked by SafeLdap before the
    /// logon.</summary>
    public bool AppliesTo(Target target) => CollectorCatalog.IsDomainController(target);

    // CollectorCatalog.Fits excludes local profiles on every DC (for all collectors, not only for AD).

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } ? ctx.Credential : null;
        ctx.Step(Tr("Establish LDAP connection"));
        SafeLdap ldap;
        try
        {
            ldap = await SafeLdap.ConnectAsync(ctx.Transport, ctx.Target.ConnectName, credential, ct).ConfigureAwait(false);
        }
        catch (NotActiveDirectoryException ex)
        {
            // Ports 88/389 open but no AD (e.g. OpenLDAP, FreeIPA, NAS): nothing to document, no error.
            ctx.Output.Status = CollectStatus.Skipped;
            ctx.Output.Warnings.Add(ex.Message);
            return;
        }
        using (ldap)
            await CollectAsync(ctx, ldap, DateTimeOffset.Now).ConfigureAwait(false);
    }

    /// <summary>Evaluation without making a connection (testable with sample data).</summary>
    internal static async Task CollectAsync(CollectContext ctx, ILdapReader ldap, DateTimeOffset now)
    {
        var data = ctx.Output.Data;
        // Without RootDSE nothing further is possible: no section, but an error of the job.
        ctx.Step(Tr("Read domain controller"));
        var (rootJson, root) = AdReader.ReadRootDse(ldap);
        data["dc"] = rootJson;
        // Bind and one query succeeded: the profile counts as confirmed. Must come before OnceAsync,
        // otherwise another job with the same profile would wait for the profile lock while this one waits for it.
        ctx.MarkAuthenticated();

        // A name with several addresses can lead to a different DC than intended: then do not assign it silently.
        var reported = rootJson["dnsHostName"]?.GetValue<string>();
        var expected = ctx.Target.HostName ?? ctx.Target.Address;
        // Compare a short name ("dc1") against the first part, otherwise the full name; not IP addresses.
        var compare = expected.Contains('.', StringComparison.Ordinal) ? reported : reported?.Split('.')[0];
        if (reported is not null && !System.Net.IPAddress.TryParse(expected, out _)
            && !string.Equals(compare, expected.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
            ctx.Output.Warnings.Add(Tr($"Connected to {reported}, expected {expected}: the data of this job comes from {reported}."));

        await ctx.SectionAsync(Tr("Read replication"), () =>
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
            await ctx.SectionAsync(Tr("Read forest"), () =>
            {
                forest = AdReader.ReadForestCore(ldap, root, rootJson["forestFunctionality"]?.GetValue<long>());
                core = true;
            }).ConfigureAwait(false);
            if (!core) return false;
            data["forest"] = forest;
            await ctx.SectionAsync(Tr("Read sites"), () => AdReader.ReadSites(ldap, root, forest)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read domain controllers of the forest"), () => forest["domainControllers"] = AdReader.ReadDomainControllers(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read optional features"), () => forest["optionalFeatures"] = AdReader.ReadOptionalFeatures(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Check LAPS schema"), () => forest["lapsSchema"] = AdReader.ReadLapsSchema(ldap, root)).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);

        await ctx.OnceAsync("ad-domain:" + root.DomainDn, async () =>
        {
            var domain = new JsonObject();
            var core = false;
            await ctx.SectionAsync(Tr("Read domain"), () =>
            {
                domain = AdReader.ReadDomainCore(ldap, root);
                core = true;
            }).ConfigureAwait(false);
            if (!core) return false;
            data["domain"] = domain;
            var sid = domain["sid"]?.GetValue<string>();
            await ctx.SectionAsync(Tr("Read fine-grained password policies"), () => domain["fineGrainedPolicies"] = AdReader.ReadFineGrainedPolicies(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read trusts"), () => domain["trusts"] = AdReader.ReadTrusts(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read organizational units"), () => domain["organizationalUnits"] = AdReader.ReadOrganizationalUnits(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read group policies"), () => domain["gpos"] = AdReader.ReadGpos(ldap, root)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Read privileged groups"), () => domain["privilegedGroups"] = AdReader.ReadPrivilegedGroups(ldap, root, sid)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Analyze user accounts"), () => domain["users"] = AdReader.UserStatistics(AdReader.SearchUsers(ldap, root), now)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Analyze computer accounts"), () => domain["computers"] = AdReader.ComputerStatistics(AdReader.SearchComputers(ldap, root), now)).ConfigureAwait(false);
            await ctx.SectionAsync(Tr("Look for signs of Entra Connect"), () => domain["entraConnect"] = AdReader.ReadEntraConnect(ldap, root)).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);
    }
}
