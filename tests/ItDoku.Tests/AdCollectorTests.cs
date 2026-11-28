using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.ActiveDirectory;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Ldap;

namespace ItDoku.Tests;

/// <summary>
/// AD-Collector mit Beispieldaten (es gibt hier keine Domäne). Die Attrappe prüft jede Suche mit derselben
/// Sperrliste wie SafeLdap und gibt nur angeforderte Attribute zurück, wie ein echter DC.
/// </summary>
public class AdCollectorTests
{
    private const string Domain = "DC=corp,DC=local";
    private const string Config = "CN=Configuration,DC=corp,DC=local";
    private const string Schema = "CN=Schema,CN=Configuration,DC=corp,DC=local";
    private const string DomainSid = "S-1-5-21-1000-2000-3000";
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

    private static string Dsa(string server, string site = "Zentrale") => $"CN=NTDS Settings,CN={server},CN=Servers,CN={site},CN=Sites,{Config}";
    private static string FileTime(DateTimeOffset t) => t.ToFileTime().ToString(CultureInfo.InvariantCulture);
    private static string Generalized(DateTimeOffset t) => t.UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + ".0Z";

    /// <summary>Attrappe: Regeln (Suchbasis, Teil des Filters) → Einträge; die erste passende Regel gewinnt.</summary>
    internal sealed class FakeLdap(string server = "dc1.corp.local") : ILdapReader
    {
        private readonly List<(string BaseDn, string FilterPart, Func<IReadOnlyList<LdapEntry>> Result)> _rules = [];
        public List<string> Queries { get; } = [];
        public string Server { get; } = server;

        public FakeLdap On(string baseDn, string filterPart, params LdapEntry[] entries)
        {
            _rules.Add((baseDn, filterPart, () => entries));
            return this;
        }

        /// <summary>Wie <see cref="On"/>, aber vor allen bisherigen Regeln (um Teile des Beispiels abzuwandeln).</summary>
        public FakeLdap Override(string baseDn, string filterPart, params LdapEntry[] entries)
        {
            _rules.Insert(0, (baseDn, filterPart, () => entries));
            return this;
        }

        /// <summary>Lässt passende Suchen scheitern; steht vor allen anderen Regeln.</summary>
        public FakeLdap Fail(string baseDn, string filterPart, string message)
        {
            _rules.Insert(0, (baseDn, filterPart, () => throw new InvalidOperationException(message)));
            return this;
        }

        public IReadOnlyList<LdapEntry> Search(string baseDn, string filter, LdapScope scope, IReadOnlyList<string> attributes)
        {
            LdapPolicy.ValidateSearch(baseDn, filter, attributes);
            // Regeln greifen auf Filter oder Attributliste (z. B. Replikation und Domänenobjekt haben denselben Filter).
            var haystack = $"{filter} [{string.Join(",", attributes)}]";
            Queries.Add($"{baseDn} | {haystack}");
            var rule = _rules.FirstOrDefault(r => r.BaseDn.Equals(baseDn, StringComparison.OrdinalIgnoreCase) && haystack.Contains(r.FilterPart, StringComparison.OrdinalIgnoreCase));
            if (rule.Result is null) return [];
            return rule.Result().Select(e => new LdapEntry(e.DistinguishedName,
                e.AttributeNames.Where(a => attributes.Contains(a, StringComparer.OrdinalIgnoreCase))
                    .Select(a => new KeyValuePair<string, IReadOnlyList<byte[]>>(a, e.Values(a))))).ToArray();
        }
    }

    private static LdapEntry E(string dn, params (string Name, object Value)[] attributes) =>
        new(dn, attributes.Select(a => new KeyValuePair<string, IReadOnlyList<byte[]>>(a.Name, a.Value switch
        {
            byte[] b => [b],
            string[] many => many.Select(Encoding.UTF8.GetBytes).ToArray(),
            _ => [Encoding.UTF8.GetBytes(Convert.ToString(a.Value, CultureInfo.InvariantCulture)!)],
        })));

    private static byte[] SidBytes(string sid)
    {
        var s = new SecurityIdentifier(sid);
        var b = new byte[s.BinaryLength];
        s.GetBinaryForm(b, 0);
        return b;
    }

    private static string Neighbor(string server, string nc, DateTimeOffset success, int result = 0, int failures = 0) =>
        $"<DS_REPL_NEIGHBOR><pszNamingContext>{nc}</pszNamingContext><pszSourceDsaDN>{Dsa(server)}</pszSourceDsaDN>" +
        $"<pszSourceDsaAddress>guid._msdcs.corp.local</pszSourceDsaAddress><ftimeLastSyncSuccess>{success.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</ftimeLastSyncSuccess>" +
        $"<ftimeLastSyncAttempt>{Now.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</ftimeLastSyncAttempt><dwLastSyncResult>{result}</dwLastSyncResult>" +
        $"<cNumConsecutiveSyncFailures>{failures}</cNumConsecutiveSyncFailures></DS_REPL_NEIGHBOR>";

    /// <summary>Eine kleine, vollständige Domäne corp.local mit zwei DCs (DC2 ist RODC) in zwei Standorten.</summary>
    internal static FakeLdap Corp(string server = "dc1.corp.local")
    {
        var adminsDn = $"CN=Domain Admins,CN=Users,{Domain}";
        return new FakeLdap(server)
            .On("", "(objectClass=*)", E("",
                ("defaultNamingContext", Domain), ("configurationNamingContext", Config), ("schemaNamingContext", Schema),
                ("rootDomainNamingContext", Domain), ("namingContexts", new[] { Domain, Config, Schema }),
                ("dnsHostName", server), ("dsServiceName", Dsa("DC1")), ("domainFunctionality", 7), ("forestFunctionality", 7),
                ("domainControllerFunctionality", 10), ("isGlobalCatalogReady", "TRUE"), ("isSynchronized", "TRUE")))
            .On(Domain, "msDS-NCRepl", E(Domain, ("msDS-NCReplInboundNeighbors", new[] { Neighbor("DC2", Domain, Now.AddMinutes(-10)) })))
            .On(Config, "msDS-NCRepl", E(Config, ("msDS-NCReplInboundNeighbors", new[] { Neighbor("DC2", Config, Now.AddDays(-3), 8453, 12) })))
            // Gesamtstruktur
            .On(Schema, "(objectClass=*)", E(Schema, ("objectVersion", 88), ("fSMORoleOwner", Dsa("DC1"))))
            .On(Schema, "lDAPDisplayName", E($"CN=ms-LAPS-Password-Expiration-Time,{Schema}", ("lDAPDisplayName", "msLAPS-PasswordExpirationTime")))
            .On($"CN=Partitions,{Config}", "systemFlags", E($"CN=CORP,CN=Partitions,{Config}", ("nCName", Domain), ("dnsRoot", "corp.local"), ("nETBIOSName", "CORP")))
            .On($"CN=Partitions,{Config}", "nCName=", E($"CN=CORP,CN=Partitions,{Config}", ("nETBIOSName", "CORP")))
            .On($"CN=Partitions,{Config}", "(objectClass=*)", E($"CN=Partitions,{Config}", ("fSMORoleOwner", Dsa("DC1"))))
            .On($"CN=Sites,{Config}", "(objectClass=site)",
                E($"CN=Zentrale,CN=Sites,{Config}", ("cn", "Zentrale"), ("description", "Hauptsitz")),
                E($"CN=Filiale,CN=Sites,{Config}", ("cn", "Filiale"), ("gPLink", "[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000001},cn=policies,cn=system,DC=corp,DC=local;0]")))
            .On($"CN=Subnets,CN=Sites,{Config}", "subnet", E($"CN=10.0.0.0/24,CN=Subnets,CN=Sites,{Config}", ("cn", "10.0.0.0/24"), ("siteObject", $"CN=Zentrale,CN=Sites,{Config}")))
            .On($"CN=Inter-Site Transports,CN=Sites,{Config}", "siteLink",
                E($"CN=DEFAULTIPSITELINK,CN=IP,CN=Inter-Site Transports,CN=Sites,{Config}", ("cn", "DEFAULTIPSITELINK"), ("cost", 100), ("replInterval", 180),
                    ("siteList", new[] { $"CN=Zentrale,CN=Sites,{Config}", $"CN=Filiale,CN=Sites,{Config}" })))
            .On($"CN=Sites,{Config}", "(objectClass=server)",
                E($"CN=DC1,CN=Servers,CN=Zentrale,CN=Sites,{Config}", ("cn", "DC1"), ("dNSHostName", "dc1.corp.local"), ("serverReference", $"CN=DC1,OU=Domain Controllers,{Domain}")),
                E($"CN=DC2,CN=Servers,CN=Filiale,CN=Sites,{Config}", ("cn", "DC2"), ("dNSHostName", "dc2.corp.local"), ("serverReference", $"CN=DC2,OU=Domain Controllers,{Domain}")),
                E($"CN=ALT,CN=Servers,CN=Zentrale,CN=Sites,{Config}", ("cn", "ALT"))) // Rest nach Herabstufung, ohne NTDS-Einstellungen
            .On($"CN=Sites,{Config}", "(objectClass=nTDSDSA)",
                E(Dsa("DC1"), ("options", 1), ("objectCategory", $"CN=NTDS-DSA,{Schema}")),
                E(Dsa("DC2", "Filiale"), ("options", 0), ("objectCategory", $"CN=NTDS-DSA-RO,{Schema}")))
            .On($"CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{Config}", "msDS-OptionalFeature",
                E("CN=Recycle Bin Feature", ("cn", "Recycle Bin Feature"), ("msDS-EnabledFeatureBL", $"CN=NTDS Settings,{Domain}")),
                E("CN=Privileged Access Management Feature", ("cn", "Privileged Access Management Feature")))
            // Domäne
            .On(Domain, "(objectClass=*)", E(Domain,
                ("objectSid", SidBytes(DomainSid)), ("msDS-Behavior-Version", 7), ("fSMORoleOwner", Dsa("DC1")), ("whenCreated", Generalized(new DateTimeOffset(2015, 3, 1, 0, 0, 0, TimeSpan.Zero))),
                ("ms-DS-MachineAccountQuota", 10), ("minPwdLength", 12), ("pwdHistoryLength", 24), ("maxPwdAge", -36288000000000L), ("minPwdAge", -864000000000L),
                ("pwdProperties", 1), ("lockoutThreshold", 5), ("lockoutDuration", -18000000000L), ("lockOutObservationWindow", -18000000000L),
                ("gPLink", "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;2]")))
            .On($"CN=RID Manager$,CN=System,{Domain}", "(objectClass=*)", E("rid", ("fSMORoleOwner", Dsa("DC1"))))
            .On($"CN=Infrastructure,{Domain}", "(objectClass=*)", E("infra", ("fSMORoleOwner", Dsa("DC2", "Filiale"))))
            .On(Domain, "krbtgt", E($"CN=krbtgt,CN=Users,{Domain}", ("pwdLastSet", FileTime(new DateTimeOffset(2019, 6, 1, 0, 0, 0, TimeSpan.Zero)))))
            .On($"CN=Password Settings Container,CN=System,{Domain}", "msDS-PasswordSettings",
                E("CN=Admins-PSO", ("cn", "Admins-PSO"), ("msDS-PasswordSettingsPrecedence", 10), ("msDS-MinimumPasswordLength", 16),
                    ("msDS-MaximumPasswordAge", -864000000000L * 90), ("msDS-PasswordComplexityEnabled", "TRUE"), ("msDS-PSOAppliesTo", adminsDn)))
            .On($"CN=System,{Domain}", "trustedDomain", E("CN=partner.local", ("trustPartner", "partner.local"), ("flatName", "PARTNER"), ("trustDirection", 3), ("trustType", 2), ("trustAttributes", 8)))
            .On(Domain, "organizationalUnit",
                E($"OU=Server,{Domain}", ("name", "Server"), ("gPLink", "[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000001},cn=policies,cn=system,DC=corp,DC=local;1]"), ("gPOptions", 1)),
                E($"OU=Vertrieb\\, Nord,{Domain}", ("name", "Vertrieb, Nord"), ("description", "Team Nord")))
            .On($"CN=Policies,CN=System,{Domain}", "groupPolicyContainer",
                E("gpo1", ("cn", "{31b2f340-016d-11d2-945f-00c04fb984f9}"), ("displayName", "Default Domain Policy"), ("flags", 0), ("versionNumber", (3 << 16) | 7)),
                E("gpo2", ("cn", "{AAAAAAAA-0000-0000-0000-000000000001}"), ("displayName", "Server-Härtung"), ("flags", 1), ("gPCWQLFilter", "[corp.local;{X};0]")))
            .On(Domain, "(&(objectClass=group)(|",
                E(adminsDn, ("sAMAccountName", "Domänen-Admins"), ("objectSid", SidBytes(DomainSid + "-512"))),
                E($"CN=Administrators,CN=Builtin,{Domain}", ("sAMAccountName", "Administratoren"), ("objectSid", SidBytes("S-1-5-32-544"))))
            .On(Domain, "memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins",
                E("u1", ("sAMAccountName", "admin.mueller"), ("displayName", "Anna Müller"), ("objectClass", new[] { "top", "person", "user" }), ("userAccountControl", 512),
                    ("lastLogonTimestamp", FileTime(Now.AddDays(-2)))),
                E("u2", ("sAMAccountName", "alt.admin"), ("objectClass", new[] { "top", "person", "user" }), ("userAccountControl", 514)))
            .On(Domain, "memberOf:1.2.840.113556.1.4.1941:=CN=Administrators",
                E("g1", ("sAMAccountName", "Domänen-Admins"), ("objectClass", new[] { "top", "group" })),
                E("u1", ("sAMAccountName", "admin.mueller"), ("objectClass", new[] { "top", "person", "user" }), ("userAccountControl", 512)))
            .On(Domain, "(&(objectCategory=person)(objectClass=user))",
                E("u1", ("sAMAccountName", "aktiv"), ("userAccountControl", 512), ("lastLogonTimestamp", FileTime(Now.AddDays(-5))), ("whenCreated", Generalized(Now.AddYears(-2)))),
                E("u2", ("sAMAccountName", "inaktiv"), ("displayName", "Ina Aktiv"), ("userAccountControl", 512), ("lastLogonTimestamp", FileTime(Now.AddDays(-120))), ("whenCreated", Generalized(Now.AddYears(-3)))),
                E("u3", ("sAMAccountName", "nie.alt"), ("userAccountControl", 512), ("whenCreated", Generalized(Now.AddDays(-200)))),
                E("u4", ("sAMAccountName", "nie.neu"), ("userAccountControl", 512), ("whenCreated", Generalized(Now.AddDays(-3)))),
                E("u5", ("sAMAccountName", "deaktiviert"), ("userAccountControl", 514 | 0x10000), ("lastLogonTimestamp", FileTime(Now.AddDays(-400)))),
                E("u6", ("sAMAccountName", "svc.backup"), ("userAccountControl", 512 | 0x10000 | 0x20), ("lastLogonTimestamp", FileTime(Now.AddDays(-1))),
                    ("pwdLastSet", FileTime(new DateTimeOffset(2018, 1, 1, 0, 0, 0, TimeSpan.Zero)))))
            .On(Domain, "(objectCategory=computer)",
                E("c1", ("name", "DC1"), ("operatingSystem", "Windows Server 2025 Standard"), ("userAccountControl", 532480), ("primaryGroupID", 516), ("lastLogonTimestamp", FileTime(Now.AddDays(-1)))),
                E("c2", ("name", "SRV1"), ("operatingSystem", "Windows Server 2025 Standard"), ("userAccountControl", 4096), ("primaryGroupID", 515),
                    ("lastLogonTimestamp", FileTime(Now.AddDays(-1))), ("msLAPS-PasswordExpirationTime", FileTime(Now.AddDays(20)))),
                E("c3", ("name", "PC-ALT"), ("operatingSystem", "Windows 10 Pro"), ("userAccountControl", 4096), ("primaryGroupID", 515),
                    ("lastLogonTimestamp", FileTime(Now.AddDays(-200))), ("ms-Mcs-AdmPwdExpirationTime", FileTime(Now.AddDays(5)))),
                E("c4", ("name", "PC-WEG"), ("userAccountControl", 4098), ("primaryGroupID", 515)),
                // Mitten in der Umstellung: beide Ablaufzeiten gesetzt, zählt aber nur einmal.
                E("c5", ("name", "PC-NEU"), ("operatingSystem", "Windows 11 Pro"), ("userAccountControl", 4096), ("primaryGroupID", 515),
                    ("lastLogonTimestamp", FileTime(Now.AddDays(-1))), ("ms-Mcs-AdmPwdExpirationTime", FileTime(Now.AddDays(5))),
                    ("msLAPS-PasswordExpirationTime", FileTime(Now.AddDays(5)))),
                // Nicht verwaltet: Gegenprobe zur Abdeckung.
                E("c6", ("name", "PC-OHNE"), ("operatingSystem", "Windows 11 Pro"), ("userAccountControl", 4096), ("primaryGroupID", 515),
                    ("lastLogonTimestamp", FileTime(Now.AddDays(-1)))))
            .On(Domain, "MSOL_", E("sync", ("sAMAccountName", "MSOL_1a2b3c"), ("description", "Account created by Microsoft Azure Active Directory Connect")));
    }

    private static (CollectContext Context, CollectorOutput Output) Context(RunShared? shared = null, string address = "dc1.corp.local")
    {
        var output = new CollectorOutput { Collector = "activedirectory", Target = address };
        var transport = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink());
        var ctx = new CollectContext(new Target { Address = address }, null, transport, output, _ => { }, TestContext.Current.CancellationToken, null, shared);
        return (ctx, output);
    }

    private static async Task<CollectorOutput> Run(FakeLdap ldap, RunShared? shared = null)
    {
        var (ctx, output) = Context(shared, ldap.Server);
        await AdCollector.CollectAsync(ctx, ldap, Now);
        return output;
    }

    [Fact]
    public async Task Reads_dc_forest_and_domain_from_a_complete_example()
    {
        var o = await Run(Corp());
        Assert.Empty(o.Warnings);
        Assert.Equal(CollectStatus.Ok, o.Status);
        var d = o.Data;

        Assert.Equal("corp.local", (string?)d["dc"]!["domainDns"]);
        Assert.Equal("Zentrale", (string?)d["dc"]!["site"]);
        Assert.Equal(7, (long?)d["dc"]!["forestFunctionality"]);

        var forest = d["forest"]!;
        Assert.Equal("corp.local", (string?)forest["name"]);
        Assert.Equal(88, (long?)forest["schemaVersion"]);
        Assert.Equal("DC1", (string?)forest["schemaMaster"]);
        Assert.Equal("CORP", (string?)forest["domains"]![0]!["netbios"]);
        Assert.Equal(["Filiale", "Zentrale"], forest["sites"]!.AsArray().Select(s => (string?)s!["name"]));
        Assert.Equal("{AAAAAAAA-0000-0000-0000-000000000001}", (string?)forest["sites"]![0]!["gpoLinks"]![0]!["gpo"]);
        Assert.Equal("Zentrale", (string?)forest["subnets"]![0]!["site"]);
        Assert.Equal(["Filiale", "Zentrale"], forest["siteLinks"]![0]!["sites"]!.AsArray().Select(s => (string?)s));
        // ALT hat keine NTDS-Einstellungen: kein DC (Gegenprobe zu DC1/DC2).
        Assert.Equal(["DC1", "DC2"], forest["domainControllers"]!.AsArray().Select(s => (string?)s!["name"]));
        Assert.True((bool?)forest["domainControllers"]![0]!["globalCatalog"]);
        Assert.False((bool?)forest["domainControllers"]![0]!["readOnly"]);
        Assert.True((bool?)forest["domainControllers"]![1]!["readOnly"]);
        Assert.Equal("Filiale", (string?)forest["domainControllers"]![1]!["site"]);
        Assert.True((bool?)forest["optionalFeatures"]!.AsArray().Single(f => (string?)f!["name"] == "Recycle Bin Feature")!["enabled"]);
        Assert.False((bool?)forest["optionalFeatures"]!.AsArray().Single(f => (string?)f!["name"] == "Privileged Access Management Feature")!["enabled"]);
        Assert.False((bool?)forest["lapsSchema"]!["legacy"]);
        Assert.True((bool?)forest["lapsSchema"]!["windows"]);

        var repl = d["replication"]!.AsArray();
        Assert.Equal(2, repl.Count);
        Assert.Equal("DC2", (string?)repl[1]!["sourceServer"]);
        Assert.Equal(8453, (long?)repl[1]!["lastResult"]);
        Assert.Equal(12, (long?)repl[1]!["consecutiveFailures"]);

        var domain = d["domain"]!;
        Assert.Equal("CORP", (string?)domain["netbios"]);
        Assert.Equal(DomainSid, (string?)domain["sid"]);
        Assert.Equal("DC2", (string?)domain["infrastructureMaster"]);
        Assert.Equal(10, (long?)domain["machineAccountQuota"]);
        Assert.Equal(new DateTimeOffset(2019, 6, 1, 0, 0, 0, TimeSpan.Zero), (DateTimeOffset?)domain["krbtgtPasswordLastSet"]);
        var policy = domain["passwordPolicy"]!;
        Assert.Equal(42 * 24 * 60, (long?)policy["maxAgeMinutes"]);
        Assert.Equal(30, (long?)policy["lockoutDurationMinutes"]);
        Assert.True((bool?)policy["complexity"]);
        Assert.False((bool?)policy["reversibleEncryption"]);
        Assert.True((bool?)domain["gpoLinks"]![0]!["enforced"]);
        Assert.Equal(90 * 24 * 60, (long?)domain["fineGrainedPolicies"]![0]!["maxAgeMinutes"]);
        Assert.Equal("Domain Admins", (string?)domain["fineGrainedPolicies"]![0]!["appliesTo"]![0]);
        Assert.Equal(8, (long?)domain["trusts"]![0]!["attributes"]);

        var ous = domain["organizationalUnits"]!.AsArray();
        Assert.Contains(ous, ou => (string?)ou!["name"] == "Vertrieb, Nord");
        var server = ous.Single(ou => (string?)ou!["name"] == "Server")!;
        Assert.True((bool?)server["blockInheritance"]);
        Assert.True((bool?)server["gpoLinks"]![0]!["disabled"]);

        var gpos = domain["gpos"]!.AsArray();
        var ddp = gpos.Single(g => (string?)g!["name"] == "Default Domain Policy")!;
        Assert.Equal("{31B2F340-016D-11D2-945F-00C04FB984F9}", (string?)ddp["guid"]);
        Assert.Equal(3, (long?)ddp["userVersion"]);
        Assert.Equal(7, (long?)ddp["computerVersion"]);
        Assert.True((bool?)gpos.Single(g => (string?)g!["name"] == "Server-Härtung")!["hasWmiFilter"]);

        var groups = domain["privilegedGroups"]!.AsArray();
        // Reihenfolge nach SID-Liste: Administratoren (S-1-5-32-544) vor Domänen-Admins (-512).
        Assert.Equal(["Administratoren", "Domänen-Admins"], groups.Select(g => (string?)g!["name"]));
        var admins = groups[1]!["members"]!.AsArray();
        Assert.Equal(["admin.mueller", "alt.admin"], admins.Select(m => (string?)m!["name"]));
        Assert.True((bool?)admins[0]!["enabled"]);
        Assert.False((bool?)admins[1]!["enabled"]);
        var builtin = groups[0]!["members"]!.AsArray();
        Assert.Equal("Gruppe", (string?)builtin.Single(m => (string?)m!["name"] == "Domänen-Admins")!["type"]);
        Assert.Equal("Benutzer", (string?)builtin.Single(m => (string?)m!["name"] == "admin.mueller")!["type"]);

        var users = domain["users"]!;
        Assert.Equal(6, (int?)users["total"]);
        Assert.Equal(5, (int?)users["enabled"]);
        Assert.Equal(1, (int?)users["passwordNotRequired"]);
        // Inaktiv: lange nicht angemeldet, oder nie angemeldet und alt. Nicht: neu angelegt, deaktiviert, aktiv.
        Assert.Equal(["inaktiv", "nie.alt"], users["inactive"]!.AsArray().Select(u => (string?)u!["name"]));
        // Kennwort läuft nie ab: nur aktivierte Konten (deaktiviert hat das Bit auch, Gegenprobe).
        Assert.Equal(["svc.backup"], users["passwordNeverExpires"]!.AsArray().Select(u => (string?)u!["name"]));

        var computers = domain["computers"]!;
        Assert.Equal(6, (int?)computers["total"]);
        Assert.Equal(5, (int?)computers["enabled"]);
        Assert.Equal(4, (int?)computers["lapsEligible"]); // ohne DC und ohne deaktivierte
        Assert.Equal(2, (int?)computers["lapsLegacy"]);
        Assert.Equal(2, (int?)computers["lapsWindows"]);
        Assert.Equal(3, (int?)computers["lapsAny"]); // PC-NEU nur einmal, PC-OHNE nicht
        Assert.Equal(["Windows 11 Pro", "Windows Server 2025 Standard", "Windows 10 Pro"], computers["operatingSystems"]!.AsArray().Select(o => (string?)o!["name"]));
        Assert.Equal(2, (int?)computers["operatingSystems"]![0]!["count"]);
        Assert.Equal(["PC-ALT"], computers["inactive"]!.AsArray().Select(c => (string?)c!["name"]));

        Assert.Equal("MSOL_1a2b3c", (string?)domain["entraConnect"]![0]!["account"]);
    }

    [Fact]
    public async Task Domain_and_forest_are_read_once_per_run_and_every_dc_still_reports_its_own_data()
    {
        var shared = new RunShared();
        var first = await Run(Corp("dc1.corp.local"), shared);
        var secondLdap = Corp("dc2.corp.local");
        var second = await Run(secondLdap, shared);

        Assert.NotNull(first.Data["domain"]);
        Assert.NotNull(first.Data["forest"]);
        Assert.Null(second.Data["domain"]);
        Assert.Null(second.Data["forest"]);
        Assert.NotNull(second.Data["dc"]);
        Assert.NotNull(second.Data["replication"]);
        Assert.DoesNotContain(secondLdap.Queries, q => q.Contains("(objectCategory=person)", StringComparison.Ordinal));

        // Gegenprobe: In einem neuen Lauf liest der DC wieder alles.
        var other = await Run(Corp("dc2.corp.local"), new RunShared());
        Assert.NotNull(other.Data["domain"]);
    }

    [Fact]
    public async Task Next_dc_reads_the_domain_when_the_first_could_not()
    {
        var shared = new RunShared();
        // Das Domänenobjekt (erkennbar an objectSid) ist auf DC1 nicht lesbar; die Replikation schon.
        var first = await Run(Corp().Fail(Domain, "objectSid", "Verbindung abgerissen"), shared);
        var second = await Run(Corp("dc2.corp.local"), shared);

        Assert.Null(first.Data["domain"]);
        Assert.Contains(first.Warnings, w => w.StartsWith("Domäne lesen:", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, first.Status);
        Assert.NotNull(second.Data["domain"]);
        // Die Gesamtstruktur hat DC1 geschafft: DC2 liest sie nicht noch einmal.
        Assert.NotNull(first.Data["forest"]);
        Assert.Null(second.Data["forest"]);
    }

    private static IEnumerable<string> Texts(ItDoku.Report.Section s) =>
        s.Blocks.SelectMany(b => b switch
        {
            ItDoku.Report.ParagraphBlock p => [p.Text],
            ItDoku.Report.TableBlock t => (t.Header ?? []).Concat(t.Rows.SelectMany(r => r)).Append(t.Caption ?? ""),
            _ => [],
        }).Append(s.Title).Concat(s.Subsections.SelectMany(Texts));

    private static List<string> DocumentTexts(params CollectorOutput[] outputs) =>
        ItDoku.Report.DocumentBuilder.Build("Kunde", outputs, Now).Sections.Single(s => s.Title == "Active Directory") is var ad ? Texts(ad).ToList() : [];

    [Fact]
    public async Task Document_shows_forest_domain_replication_and_accounts()
    {
        var shared = new RunShared();
        var dc1 = await Run(Corp(), shared);
        var dc2 = await Run(Corp("dc2.corp.local"), shared);
        var texts = DocumentTexts(dc1, dc2);
        var all = string.Join("\n", texts);

        Assert.Contains("Gesamtstruktur corp.local", texts);
        Assert.Contains("Domäne corp.local", texts);
        Assert.Contains("Windows Server 2016", texts);
        Assert.Contains("88 (Windows Server 2019/2022)", texts);
        Assert.Contains("aktiviert", texts); // Papierkorb
        Assert.Contains("Windows LAPS", texts);
        // Replikation beider DCs (je zwei Verbindungen, je eine fehlerhaft); Fehler stehen vorne.
        Assert.Contains("4 eingehende Replikationsverbindungen, davon 2 mit Fehler.", texts);
        Assert.True(texts.IndexOf("Fehler 8453") < texts.IndexOf("erfolgreich"));
        Assert.Contains("Server", texts);
        Assert.Contains("Vertrieb, Nord", texts);
        Assert.Contains("Server-Härtung (deaktiviert)", texts);
        Assert.Contains("Default Domain Policy (erzwungen)", texts);
        Assert.Contains("2 Gruppenrichtlinienobjekte, davon 0 nirgends verknüpft.", texts);
        Assert.Contains("42 Tage", texts);
        Assert.Contains("30 Minuten", texts);
        Assert.Contains("admin.mueller", texts);
        Assert.Contains("Ina Aktiv", texts);
        Assert.Contains("svc.backup", texts);
        Assert.Contains("PC-ALT", texts);
        Assert.Contains("3 von 4 (75 %; Windows LAPS 2, LAPS alt 2)", texts.Select(t => t.Replace(' ', ' ')));
        Assert.Contains("MSOL_1a2b3c", texts);
        Assert.Contains("2019", all);
        // Gegenprobe: Kein Hinweis auf fehlende Daten, wenn ein DC sie geliefert hat.
        Assert.DoesNotContain("von keinem Domänencontroller", all);
    }

    [Fact]
    public async Task Document_says_so_when_no_dc_could_read_the_domain()
    {
        var o = await Run(Corp().Fail(Domain, "objectSid", "Zugriff verweigert"));
        var texts = DocumentTexts(o);
        Assert.Contains(texts, t => t.StartsWith("Die domänenweiten Daten konnten von keinem", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.Contains("Zugriff verweigert", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Members_through_the_primary_group_are_listed_for_domain_groups_only()
    {
        var ldap = Corp().On(Domain, "(primaryGroupID=512)",
            E("u9", ("sAMAccountName", "versteckt"), ("objectClass", new[] { "top", "person", "user" }), ("userAccountControl", 512)),
            // Schon über memberOf gefunden: darf nicht doppelt erscheinen.
            E("u1", ("sAMAccountName", "admin.mueller"), ("objectClass", new[] { "top", "person", "user" }), ("userAccountControl", 512)));
        var o = await Run(ldap);
        var groups = o.Data["domain"]!["privilegedGroups"]!.AsArray();
        var admins = groups.Single(g => (string?)g!["sid"] == DomainSid + "-512")!["members"]!.AsArray().Select(m => (string?)m!["name"]).ToList();
        Assert.Equal(["admin.mueller", "alt.admin", "versteckt"], admins);
        // Gegenprobe: Für die Builtin-Gruppe (keine Domänen-RID) wird nicht nach primaryGroupID gesucht.
        Assert.Single(ldap.Queries, q => q.Contains("primaryGroupID=", StringComparison.Ordinal) && !q.Contains("primaryGroupID]", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Forest_only_groups_are_queried_in_the_root_domain_only()
    {
        static string GroupQuery(FakeLdap l) => l.Queries.Single(q => q.Contains("(&(objectClass=group)(|", StringComparison.Ordinal));
        string Rid(int rid) => AdValues.SidFilterValue(new SecurityIdentifier($"{DomainSid}-{rid}"));

        var rootLdap = Corp();
        await Run(rootLdap);
        Assert.Contains(Rid(519), GroupQuery(rootLdap));

        // Kind-Domäne: Stamm ist eine andere Domäne.
        var child = Corp().Override("", "(objectClass=*)", E("",
            ("defaultNamingContext", Domain), ("configurationNamingContext", Config), ("schemaNamingContext", Schema),
            ("rootDomainNamingContext", "DC=root,DC=local"), ("namingContexts", new[] { Domain }), ("dnsHostName", "dc1.corp.local"), ("dsServiceName", Dsa("DC1"))));
        await Run(child);
        var query = GroupQuery(child);
        Assert.DoesNotContain(Rid(519), query);
        Assert.DoesNotContain(Rid(518), query);
        Assert.Contains(Rid(512), query);
    }

    [Fact]
    public async Task Without_a_domain_sid_only_builtin_groups_and_dns_admins_are_queried()
    {
        var ldap = Corp().Override(Domain, "objectSid", E(Domain, ("msDS-Behavior-Version", 7)));
        await Run(ldap);
        var query = ldap.Queries.Single(q => q.Contains("(&(objectClass=group)(|", StringComparison.Ordinal));
        Assert.Contains(AdValues.SidFilterValue(new SecurityIdentifier("S-1-5-32-544")), query);
        Assert.Contains("DnsAdmins", query);
        Assert.Equal(6, query.Split("(objectSid=").Length - 1 + query.Split("(sAMAccountName=").Length - 1);
    }

    [Fact]
    public async Task Unlimited_values_are_kept_apart_from_unread_ones()
    {
        var ldap = Corp().Override(Domain, "objectSid", E(Domain,
            ("objectSid", SidBytes(DomainSid)), ("maxPwdAge", long.MinValue), ("minPwdAge", 0), ("lockoutThreshold", 5), ("lockoutDuration", long.MinValue)));
        var o = await Run(ldap);
        var policy = o.Data["domain"]!["passwordPolicy"]!;
        Assert.True((bool?)policy["maxAgeMinutesUnlimited"]);
        Assert.Null(policy["maxAgeMinutes"]);
        Assert.Null(policy["lockoutWindowMinutesUnlimited"]); // nicht gelesen: kein Kennzeichen
        var texts = DocumentTexts(o);
        Assert.Contains("läuft nie ab", texts);
        Assert.Contains("sofort änderbar", texts);
        Assert.Contains("bis zur Entsperrung durch einen Admin", texts);
    }

    [Fact]
    public async Task Lockout_duration_is_hidden_without_a_lockout_threshold()
    {
        // Ohne FGPP, damit „Sperrdauer“ nicht aus deren Spaltenkopf kommt.
        static FakeLdap Policy(int threshold) => Corp()
            .Override($"CN=Password Settings Container,CN=System,{Domain}", "msDS-PasswordSettings")
            .Override(Domain, "objectSid", E(Domain, ("objectSid", SidBytes(DomainSid)), ("lockoutThreshold", threshold), ("lockoutDuration", -18000000000L)));
        var texts = DocumentTexts(await Run(Policy(0)));
        Assert.Contains("keine Sperre", texts);
        Assert.DoesNotContain("Sperrdauer", texts);
        // Gegenprobe: mit Schwelle steht die Sperrdauer da.
        Assert.Contains("Sperrdauer", DocumentTexts(await Run(Policy(5))));
    }

    [Fact]
    public async Task Failed_sections_say_not_read_instead_of_none()
    {
        var o = await Run(Corp().Fail(Domain, "MSOL_", "Zeitüberschreitung").Fail($"CN=Policies,CN=System,{Domain}", "groupPolicyContainer", "Zeitüberschreitung")
            .Fail($"CN=System,{Domain}", "trustedDomain", "Zeitüberschreitung"));
        var texts = DocumentTexts(o);
        Assert.DoesNotContain("Keine Dienstkonten von Entra Connect oder Cloud Sync gefunden.", texts);
        Assert.DoesNotContain(texts, t => t.StartsWith("0 Gruppenrichtlinienobjekte", StringComparison.Ordinal));
        Assert.DoesNotContain("Keine Vertrauensstellungen.", texts);
        Assert.True(texts.Count(t => t == "nicht gelesen (siehe Hinweise zur Abfrage)") >= 3);
        Assert.Contains(texts, t => t.StartsWith("Gruppenrichtlinien wurden nicht gelesen", StringComparison.Ordinal));

        // Gegenprobe: gelesen, aber leer, heißt „keine“.
        var empty = await Run(Corp().Override(Domain, "MSOL_").Override($"CN=System,{Domain}", "trustedDomain"));
        var emptyTexts = DocumentTexts(empty);
        Assert.Contains("Keine Dienstkonten von Entra Connect oder Cloud Sync gefunden.", emptyTexts);
        Assert.Contains("Keine Vertrauensstellungen.", emptyTexts);
    }

    [Fact]
    public void Chapter_explains_when_no_dc_could_be_read()
    {
        var failed = new CollectorOutput { Collector = "activedirectory", Target = "10.0.0.5", Status = CollectStatus.Failed, Errors = ["Anmeldung per LDAP abgelehnt"] };
        var texts = DocumentTexts(failed);
        Assert.Contains("Active Directory konnte auf keinem Domänencontroller gelesen werden.", texts);
        Assert.Contains("Anmeldung per LDAP abgelehnt", texts);

        var skipped = new CollectorOutput { Collector = "activedirectory", Target = "10.0.0.6", Status = CollectStatus.Skipped, Warnings = ["kein Active-Directory-Domänencontroller"] };
        Assert.Contains("Kein Active-Directory-Domänencontroller gefunden.", DocumentTexts(skipped));
    }

    [Fact]
    public async Task Role_owner_on_a_removed_dc_is_flagged()
    {
        var deleted = @"CN=NTDS Settings\0ADEL:1234,CN=DC0\0ADEL:5678,CN=LostAndFoundConfig,CN=Configuration,DC=corp,DC=local";
        var o = await Run(Corp().Override($"CN=RID Manager$,CN=System,{Domain}", "(objectClass=*)", E("rid", ("fSMORoleOwner", deleted))));
        Assert.Equal("DC0 (gelöscht)", (string?)o.Data["domain"]!["ridMaster"]);
        Assert.Contains(DocumentTexts(o), t => t.StartsWith("Eine FSMO-Rolle liegt bei einem entfernten", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Replication_problems_are_reported_not_dropped()
    {
        var o = await Run(Corp()
            .Fail(Schema, "msDS-NCRepl", "Zugriff verweigert")
            .Override(Config, "msDS-NCRepl", E(Config, ("msDS-NCReplInboundNeighbors", new[] { "<kaputt", Neighbor("DC2", Config, Now) + "\0" }))));
        var repl = o.Data["replication"]!.AsArray();
        Assert.Equal(2, repl.Count); // Domäne + der gültige Konfigurationseintrag (mit \0 am Ende)
        Assert.Contains(o.Warnings, w => w.Contains("Replikation für " + Schema, StringComparison.Ordinal));
        Assert.Contains(o.Warnings, w => w.Contains("1 Partnereinträge nicht auswertbar", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, o.Status);
    }

    [Theory]
    [InlineData("dc1.corp.local", false)]
    [InlineData("dc1", false)]
    [InlineData("10.0.0.5", false)]
    [InlineData("dc9.corp.local", true)]
    public async Task Connected_dc_is_compared_with_the_target(string address, bool warns)
    {
        var (ctx, output) = Context(null, address);
        await AdCollector.CollectAsync(ctx, Corp("dc1.corp.local"), Now);
        Assert.Equal(warns, output.Warnings.Any(w => w.StartsWith("Verbunden mit dc1.corp.local", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Never_logged_on_computers_are_inactive_only_when_old_and_legacy_laps_schema_is_seen()
    {
        var o = await Run(Corp()
            .Override(Domain, "(objectCategory=computer)",
                E("c1", ("name", "NEU"), ("userAccountControl", 4096), ("whenCreated", Generalized(Now.AddDays(-3)))),
                E("c2", ("name", "ALT"), ("userAccountControl", 4096), ("whenCreated", Generalized(Now.AddDays(-300)))))
            .Override(Schema, "lDAPDisplayName", E("x", ("lDAPDisplayName", "ms-Mcs-AdmPwdExpirationTime"))));
        Assert.Equal(["ALT"], o.Data["domain"]!["computers"]!["inactive"]!.AsArray().Select(c => (string?)c!["name"]));
        Assert.True((bool?)o.Data["forest"]!["lapsSchema"]!["legacy"]);
        Assert.False((bool?)o.Data["forest"]!["lapsSchema"]!["windows"]);
        // LAPS-Schema da, aber keine Ablaufzeit sichtbar: Hinweis auf mögliche fehlende Leserechte.
        Assert.Contains(DocumentTexts(o), t => t.StartsWith("Das LAPS-Schema ist vorhanden, aber", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Protected_users_are_shown_apart_from_privileged_groups()
    {
        var o = await Run(Corp().Override(Domain, "(&(objectClass=group)(|",
            E($"CN=Protected Users,CN=Users,{Domain}", ("sAMAccountName", "Protected Users"), ("objectSid", SidBytes(DomainSid + "-525")))));
        Assert.True((bool?)o.Data["domain"]!["privilegedGroups"]![0]!["protective"]);
        Assert.Contains(DocumentTexts(o), t => t.StartsWith("Geschützte Benutzer (Protected Users)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Missing_root_dse_fails_the_job_instead_of_reporting_an_empty_domain()
    {
        var (ctx, _) = Context();
        await Assert.ThrowsAsync<InvalidOperationException>(() => AdCollector.CollectAsync(ctx, new FakeLdap(), Now));
    }

    [Fact]
    public void Fake_applies_the_same_block_list_as_safe_ldap()
    {
        // Gegenprobe zur vollständigen Auswertung oben: Die Attrappe würde eine gesperrte Suche des Collectors bemerken.
        Assert.Throws<ReadOnlyViolationException>(() => Corp().Search(Domain, "(objectClass=computer)", LdapScope.Subtree, ["ms-Mcs-AdmPwd"]));
    }

    [Theory]
    [InlineData(88, 389, true)]
    [InlineData(389, 445, false)]
    [InlineData(88, 445, false)]
    public void Applies_only_to_domain_controllers(int a, int b, bool expected)
    {
        Assert.Equal(expected, new AdCollector().AppliesTo(new Target { Address = "10.0.0.1", OpenPorts = [a, b] }));
    }
}
